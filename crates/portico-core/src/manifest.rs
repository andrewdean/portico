//! Vertical-Slice Capability Manifest (`portico-slice.json`) ADT, zero-dependency
//! JSON parser & pretty serializer, and architectural fitness validator.

use std::collections::BTreeMap;
use std::fmt;

use crate::json::{JsonParseError, JsonValue};
use crate::types::{ActionName, BusTopic, RoutePattern, SliceId, TopicName, TypeError, WidgetTag};

/// Vertical slice backend implementation language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SliceImpl {
    /// Pure Roc vertical slice (zero Rust required).
    Roc,
    /// Heavy data / compute Rust vertical slice.
    Rust,
    /// Polyglot Python HTTP / HTML-fragment vertical slice.
    Python,
    /// Polyglot Node.js HTTP / HTML-fragment vertical slice.
    Node,
}

impl SliceImpl {
    /// Wire JSON string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Roc => "roc",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Node => "node",
        }
    }

    fn parse(s: &str) -> Result<Self, ManifestError> {
        match s {
            "roc" => Ok(Self::Roc),
            "rust" => Ok(Self::Rust),
            "python" => Ok(Self::Python),
            "node" => Ok(Self::Node),
            other => Err(ManifestError::InvalidField {
                field: "implementation",
                message: format!("expected 'roc', 'rust', 'python', or 'node', found '{other}'"),
            }),
        }
    }
}

/// Supported BFF-to-slice upstream transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceTransport {
    /// Mounted in-process inside the Axum BFF.
    InProcess,
    /// Standard HTTP / SSE / WebSocket reverse proxy.
    Http,
    /// `ConnectRPC` (HTTP/1.1 & HTTP/2, JSON or Protobuf).
    ConnectRpc,
    /// Native gRPC (HTTP/2 + Protobuf).
    Grpc,
    /// Apache Arrow Flight streaming data slice.
    ArrowFlight,
}

impl ServiceTransport {
    /// Wire JSON string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProcess => "in-process",
            Self::Http => "http",
            Self::ConnectRpc => "connect",
            Self::Grpc => "grpc",
            Self::ArrowFlight => "arrow-flight",
        }
    }

    fn parse(s: &str) -> Result<Self, ManifestError> {
        match s {
            "in-process" => Ok(Self::InProcess),
            "http" => Ok(Self::Http),
            "connect" | "connectrpc" => Ok(Self::ConnectRpc),
            "grpc" => Ok(Self::Grpc),
            "arrow-flight" => Ok(Self::ArrowFlight),
            other => Err(ManifestError::InvalidField {
                field: "service.transport",
                message: format!("unsupported transport '{other}'"),
            }),
        }
    }
}

/// Service routing & transport configuration for a slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// Upstream protocol used by the Portal BFF.
    pub transport: ServiceTransport,
    /// Optional upstream URI (absent for `InProcess` slices).
    pub upstream: Option<String>,
    /// Portal mount path (must equal `/mfe/<id>`).
    pub mount_path: String,
    /// Health probe path (e.g. `/healthz`).
    pub health_path: String,
    /// Optional per-endpoint Cedar action bindings for generic BFF reverse proxying.
    /// Keys use `"METHOD /path/pattern"` where `*` or `:param` matches any single path segment
    /// (e.g. `"POST /orders/*/toggle" => Action::PauseAlgo`).
    pub route_actions: BTreeMap<String, ActionName>,
}

/// Dedicated `PostgreSQL` schema configuration for a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresSpec {
    /// `PostgreSQL` schema name (must equal `slice_<id>`).
    pub schema: String,
    /// Relative path to slice-owned SQL migrations directory.
    pub migrations_dir: String,
    /// Whether the slice participates in transactional outbox publishing.
    pub outbox: bool,
}

/// Dedicated Valkey / Redis keyspace configuration for a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValkeySpec {
    /// Mandatory key prefix (must equal `portico:s:<id>:`).
    pub prefix: String,
    /// Enabled Valkey capabilities (e.g. `cache`, `pubsub`, `idempotency`).
    pub features: Vec<String>,
}

/// Storage infrastructure owned by a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StorageSpec {
    /// Optional `PostgreSQL` schema spec.
    pub postgres: Option<PostgresSpec>,
    /// Optional Valkey/Redis namespace spec.
    pub valkey: Option<ValkeySpec>,
}

/// Kafka topic produced by a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaProduceSpec {
    /// Produced Kafka topic (must start with `portico.<id>.`).
    pub topic: TopicName,
    /// Partition key field name.
    pub key_field: String,
    /// Relative path to schema file (e.g. `.proto`).
    pub schema: String,
    /// Delivery guarantee (e.g. `outbox` or `direct`).
    pub delivery: String,
}

/// Kafka topic consumed by a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaConsumeSpec {
    /// Consumed Kafka topic.
    pub topic: TopicName,
    /// Consumer group identifier.
    pub group_id: String,
    /// Slice handler function name.
    pub handler: String,
    /// Slice-owned dead-letter queue topic (must start with `portico.dlq.<id>`).
    pub dlq: TopicName,
    /// Idempotency store (`postgres` or `valkey`).
    pub idempotency: String,
}

/// Kafka messaging topology for a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KafkaSpec {
    /// Topics produced by this slice.
    pub produces: Vec<KafkaProduceSpec>,
    /// Topics consumed by this slice.
    pub consumes: Vec<KafkaConsumeSpec>,
}

/// AI Agent autonomy & OBO approval policy for a slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPolicy {
    /// Whether autonomous (non-OBO) AI agents may invoke slice actions.
    pub allow_autonomous: bool,
    /// Whether On-Behalf-Of (OBO) AI agents may act under human delegation.
    pub allow_obo: bool,
    /// Actions requiring explicit human-in-the-loop approval in Cedar `context`.
    pub human_approval_actions: Vec<ActionName>,
}

/// Cedar policy and namespace ownership metadata for a slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySpec {
    /// Relative path to slice-owned Cedar policy file.
    pub cedar_policies: String,
    /// Cedar namespace (must equal the slice's `SliceId`).
    pub namespace: String,
    /// AI agent autonomy and OBO constraints.
    pub agent_policy: AgentPolicy,
}

/// Screen layout mutability policy for the Portal Shell layout engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompositionPolicy {
    /// Governed screen with fixed layout; no add/remove/reorder.
    Fixed,
    /// Fixed skeleton with allowlisted swappable slots and saved defaults.
    Configurable,
    /// Full user mashup builder with drag/resize/channel binding.
    Composable,
}

impl CompositionPolicy {
    /// Wire JSON mode label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::Configurable => "configurable",
            Self::Composable => "composable",
        }
    }

    fn parse(s: &str) -> Result<Self, ManifestError> {
        match s {
            "fixed" => Ok(Self::Fixed),
            "configurable" => Ok(Self::Configurable),
            "composable" => Ok(Self::Composable),
            other => Err(ManifestError::InvalidField {
                field: "navigation.routes[].composition",
                message: format!("expected 'fixed', 'configurable', or 'composable', found '{other}'"),
            }),
        }
    }
}

/// Two-stage breadcrumb configuration for a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreadcrumbSpec {
    /// Optional parent navigation item ID.
    pub parent: Option<String>,
    /// Static or parameterized breadcrumb label (e.g. `{requestId}`).
    pub label: String,
    /// Optional `PorticoEvent` topic enriching the breadcrumb title dynamically.
    pub dynamic_title_topic: Option<BusTopic>,
}

/// Top or side navigation entry contributed by a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavItemSpec {
    /// Navigation group name (e.g. `Govern`, `Discover`).
    pub group: String,
    /// Group sort priority.
    pub group_order: u32,
    /// Unique navigation entry ID.
    pub id: String,
    /// User-visible label.
    pub label: String,
    /// Icon identifier.
    pub icon: String,
    /// Target route path.
    pub path: RoutePattern,
    /// Sort priority within the group.
    pub order: u32,
    /// Optional `PorticoEvent` topic streaming live badge counts.
    pub badge_topic: Option<BusTopic>,
    /// Cedar actions required to render this navigation entry.
    pub require: Vec<ActionName>,
}

/// Portal route contributed by a vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSpec {
    /// URL pattern (e.g. `/govern/access-requests/:requestId`).
    pub pattern: RoutePattern,
    /// Logical screen identifier.
    pub screen: String,
    /// Layout mutability policy.
    pub composition: CompositionPolicy,
    /// Optional two-stage breadcrumb metadata.
    pub breadcrumb: Option<BreadcrumbSpec>,
}

/// Portal navigation and routing contributions from a slice.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NavigationSpec {
    /// Top navigation bar items.
    pub top_nav: Vec<NavItemSpec>,
    /// Side navigation items.
    pub side_nav: Vec<NavItemSpec>,
    /// Owned URL routes.
    pub routes: Vec<RouteSpec>,
}

/// Topology 2.5 micro-frontend hosting tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WidgetRuntime {
    /// Tier 1: Pure Roc + `roc-forge` Web Component on shared Portal Import Map.
    RocWc,
    /// Tier 2: Scoped-dependency Web Component with dedicated Import Map scope.
    ScopedWc,
    /// Tier 3: Sandboxed `<iframe>` with allowlisted `postMessage` bridge.
    Iframe,
    /// Hypermedia Tier: Polyglot HTMX/Datastar HTML-fragment backend bound to `<portico-render-slot>` with SSR hydration.
    RenderSlot,
}

impl WidgetRuntime {
    /// Wire JSON runtime label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RocWc => "roc-wc",
            Self::ScopedWc => "scoped-wc",
            Self::Iframe => "iframe",
            Self::RenderSlot => "render-slot",
        }
    }

    fn parse(s: &str) -> Result<Self, ManifestError> {
        match s {
            "roc-wc" => Ok(Self::RocWc),
            "scoped-wc" => Ok(Self::ScopedWc),
            "iframe" => Ok(Self::Iframe),
            "render-slot" => Ok(Self::RenderSlot),
            other => Err(ManifestError::InvalidField {
                field: "widgets[].runtime",
                message: format!(
                    "expected 'roc-wc', 'scoped-wc', 'iframe', or 'render-slot', found '{other}'"
                ),
            }),
        }
    }
}

/// Layout sizing and opt-in zoom metadata for a widget (`zoomable` defaults to `false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidgetSizing {
    /// Opt-in maximize control on `<portico-slot>` (defaults to `false`).
    pub zoomable: bool,
    /// Minimum grid columns out of 12.
    pub min_cols: u8,
    /// Preferred CSS height (e.g. `340px`).
    pub preferred_height: String,
}

impl Default for WidgetSizing {
    fn default() -> Self {
        Self {
            zoomable: false,
            min_cols: 4,
            preferred_height: "320px".to_owned(),
        }
    }
}

/// Micro-frontend widget descriptor rendered inside `<portico-slot>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidgetSpec {
    /// Unique widget identifier within the slice.
    pub id: String,
    /// Topology 2.5 hosting tier.
    pub runtime: WidgetRuntime,
    /// Validated HTML custom element tag (e.g. `portico-access-request-card`).
    pub tag: WidgetTag,
    /// ESM module entrypoint URL or iframe URL.
    pub entry: String,
    /// Cedar actions required to mount this widget.
    pub require: Vec<ActionName>,
    /// Grid sizing and opt-in zoom behavior.
    pub sizing: WidgetSizing,
    /// Observed HTML attribute names.
    pub attrs: Vec<String>,
    /// `PorticoCmd` topics emitted by this widget.
    pub commands: Vec<BusTopic>,
    /// `PorticoEvent` topics emitted by this widget.
    pub events_emitted: Vec<BusTopic>,
    /// `PorticoEvent` topics consumed by this widget.
    pub events_consumed: Vec<BusTopic>,
    /// Optional persona identifiers that auto-discover this widget on their landing page.
    pub persona_affinities: Vec<String>,
}

/// Hybrid search field mapping (dense ONNX + sparse BM25/SPLADE).
#[derive(Debug, Clone, PartialEq)]
pub struct SearchFieldSpec {
    /// Logical field name (`title`, `body`, `keywords`, etc.).
    pub name: String,
    /// Source entity attribute name.
    pub source: String,
    /// Whether indexed into the dense vector.
    pub dense: bool,
    /// Whether indexed into the sparse vector.
    pub sparse: bool,
    /// RRF/scoring boost weight.
    pub boost: f64,
}

/// Faceted search dimension declared by a slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchFacetSpec {
    /// Payload field name.
    pub name: String,
    /// Qdrant payload schema type (`keyword`, `datetime`, etc.).
    pub facet_type: String,
    /// User-facing facet label.
    pub label: String,
}

/// Widget descriptor for Quick-Peek Drawer / Pin-to-Workspace deep links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchDeepLinkWidget {
    /// Widget ID to mount in the drawer or workspace.
    pub mfe: String,
    /// Attribute template bindings (e.g. `request-id` -> `{id}`).
    pub attrs: BTreeMap<String, String>,
}

/// Portal-wide Qdrant hybrid search registration for a vertical slice.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchSpec {
    /// Indexed entity type identifier (e.g. `access_request`).
    pub entity_type: String,
    /// User-facing entity category name.
    pub display_name: String,
    /// Kafka CDC topic feeding Qdrant ingestion.
    pub kafka_topic: TopicName,
    /// Full re-index snapshot endpoint path.
    pub snapshot_path: String,
    /// Indexed dense/sparse fields.
    pub fields: Vec<SearchFieldSpec>,
    /// Searchable facet dimensions.
    pub facets: Vec<SearchFacetSpec>,
    /// Cedar action enforced via Qdrant ACL pre-filtering.
    pub acl_action: ActionName,
    /// Full-page deep-link route pattern.
    pub deep_link_route: RoutePattern,
    /// Optional widget metadata for quick-peek drawer & pinning.
    pub deep_link_widget: Option<SearchDeepLinkWidget>,
    /// Whether the Quick-Peek slide-over drawer is supported.
    pub drawer_supported: bool,
}

/// Complete single-source-of-truth capability manifest (`portico-slice.json`)
/// for a `Portico` vertical slice.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityManifest {
    /// Manifest schema version (e.g. `"1.0"`).
    pub schema_version: String,
    /// Validated vertical slice identifier.
    pub id: SliceId,
    /// `SemVer` release string.
    pub version: String,
    /// Backend implementation language (`roc` or `rust`).
    pub implementation: SliceImpl,
    /// BFF service routing & transport specification.
    pub service: ServiceSpec,
    /// Dedicated storage resources (`PostgreSQL` schema + Valkey prefix).
    pub storage: StorageSpec,
    /// Kafka messaging topology.
    pub messaging: KafkaSpec,
    /// Cedar policy & AI agent OBO security rules.
    pub security: SecuritySpec,
    /// Portal navigation and route definitions.
    pub navigation: NavigationSpec,
    /// Micro-frontend widget definitions.
    pub widgets: Vec<WidgetSpec>,
    /// Optional Qdrant hybrid search registration.
    pub search: Option<SearchSpec>,
}

/// Errors encountered when parsing a `CapabilityManifest` from JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Raw JSON syntax error.
    Json {
        /// Byte offset where JSON parsing failed.
        offset: usize,
        /// Human-readable JSON syntax diagnostic.
        message: String,
    },
    /// Required field was missing from the JSON object.
    MissingField {
        /// Dot-delimited field path.
        field: &'static str,
    },
    /// Field had an invalid type or failed domain validation.
    InvalidField {
        /// Dot-delimited field path.
        field: &'static str,
        /// Human-readable error explanation.
        message: String,
    },
}

impl From<JsonParseError> for ManifestError {
    fn from(err: JsonParseError) -> Self {
        Self::Json {
            offset: err.offset,
            message: err.message,
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json { offset, message } => {
                write!(f, "manifest JSON error at byte {offset}: {message}")
            }
            Self::MissingField { field } => write!(f, "missing required manifest field '{field}'"),
            Self::InvalidField { field, message } => {
                write!(f, "invalid manifest field '{field}': {message}")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

/// Architectural fitness violation detected by `CapabilityManifest::validate_manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestViolation {
    /// `storage.postgres.schema` does not equal `slice_<id>`.
    PostgresSchemaMismatch {
        /// Required schema (`slice_<id>`).
        expected: String,
        /// Configured schema.
        actual: String,
    },
    /// `storage.valkey.prefix` does not equal `portico:s:<id>:`.
    ValkeyPrefixMismatch {
        /// Required prefix (`portico:s:<id>:`).
        expected: String,
        /// Configured prefix.
        actual: String,
    },
    /// Produced Kafka topic does not start with `portico.<id>.`.
    KafkaProduceTopicPrefix {
        /// Required topic prefix (`portico.<id>.`).
        expected_prefix: String,
        /// Violating topic name.
        actual_topic: String,
    },
    /// Consumed Kafka DLQ does not start with `portico.dlq.<id>`.
    KafkaConsumeDlqPrefix {
        /// Required DLQ prefix (`portico.dlq.<id>`).
        expected_prefix: String,
        /// Violating DLQ topic name.
        actual_dlq: String,
    },
    /// `security.namespace` does not equal `self.id`.
    SecurityNamespaceMismatch {
        /// Required namespace (`<id>`).
        expected: String,
        /// Configured namespace.
        actual: String,
    },
    /// Widget declaration has an empty `id`, empty `entry`, or invalid tag.
    InvalidWidget {
        /// Index of the violating widget.
        index: usize,
        /// Explanation of the violation.
        reason: String,
    },
}

impl fmt::Display for ManifestViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PostgresSchemaMismatch { expected, actual } => write!(
                f,
                "Postgres schema isolation violation: expected '{expected}', found '{actual}'"
            ),
            Self::ValkeyPrefixMismatch { expected, actual } => write!(
                f,
                "Valkey prefix isolation violation: expected '{expected}', found '{actual}'"
            ),
            Self::KafkaProduceTopicPrefix {
                expected_prefix,
                actual_topic,
            } => write!(
                f,
                "Kafka produce topic isolation violation: '{actual_topic}' must start with '{expected_prefix}'"
            ),
            Self::KafkaConsumeDlqPrefix {
                expected_prefix,
                actual_dlq,
            } => write!(
                f,
                "Kafka consume DLQ isolation violation: '{actual_dlq}' must start with '{expected_prefix}'"
            ),
            Self::SecurityNamespaceMismatch { expected, actual } => write!(
                f,
                "Cedar security namespace violation: expected '{expected}', found '{actual}'"
            ),
            Self::InvalidWidget { index, reason } => {
                write!(f, "widget[{index}] violation: {reason}")
            }
        }
    }
}

impl CapabilityManifest {
    /// Checks all `Portico` vertical-slice architectural fitness invariants and returns
    /// every violation discovered (an empty `Vec` means the manifest is compliant).
    pub fn validate_manifest(&self) -> Vec<ManifestViolation> {
        let mut violations = Vec::new();

        // 1. Postgres schema MUST equal `slice_<id>`
        if let Some(pg) = &self.storage.postgres {
            let expected = self.id.postgres_schema();
            if pg.schema != expected {
                violations.push(ManifestViolation::PostgresSchemaMismatch {
                    expected,
                    actual: pg.schema.clone(),
                });
            }
        }

        // 2. Valkey prefix MUST equal `portico:s:<id>:`
        if let Some(vk) = &self.storage.valkey {
            let expected = self.id.valkey_prefix();
            if vk.prefix != expected {
                violations.push(ManifestViolation::ValkeyPrefixMismatch {
                    expected,
                    actual: vk.prefix.clone(),
                });
            }
        }

        // 3. Every produced Kafka topic MUST start with `portico.<id>.`
        let produce_prefix = format!("portico.{}.", self.id.as_str());
        for prod in &self.messaging.produces {
            if !prod.topic.as_str().starts_with(&produce_prefix) {
                violations.push(ManifestViolation::KafkaProduceTopicPrefix {
                    expected_prefix: produce_prefix.clone(),
                    actual_topic: prod.topic.as_str().to_owned(),
                });
            }
        }

        // 4. Every consumed Kafka DLQ MUST start with `portico.dlq.<id>`
        let dlq_prefix = self.id.kafka_dlq();
        for cons in &self.messaging.consumes {
            if !cons.dlq.as_str().starts_with(&dlq_prefix) {
                violations.push(ManifestViolation::KafkaConsumeDlqPrefix {
                    expected_prefix: dlq_prefix.clone(),
                    actual_dlq: cons.dlq.as_str().to_owned(),
                });
            }
        }

        // 5. Security namespace MUST equal `self.id`
        if self.security.namespace != self.id.as_str() {
            violations.push(ManifestViolation::SecurityNamespaceMismatch {
                expected: self.id.as_str().to_owned(),
                actual: self.security.namespace.clone(),
            });
        }

        // 6. Every widget tag must be valid and non-empty (plus id/entry non-empty)
        for (index, widget) in self.widgets.iter().enumerate() {
            if widget.id.trim().is_empty() {
                violations.push(ManifestViolation::InvalidWidget {
                    index,
                    reason: "widget id cannot be empty".to_owned(),
                });
            }
            if widget.entry.trim().is_empty() {
                violations.push(ManifestViolation::InvalidWidget {
                    index,
                    reason: "widget entry cannot be empty".to_owned(),
                });
            }
            if let Err(err) = WidgetTag::parse(widget.tag.as_str()) {
                violations.push(ManifestViolation::InvalidWidget {
                    index,
                    reason: format!("invalid widget tag: {err}"),
                });
            }
        }

        violations
    }

    /// Serializes this manifest into pretty-printed canonical `portico-slice.json`.
    pub fn to_json_pretty(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    /// Parses a `CapabilityManifest` from canonical `portico-slice.json` text.
    pub fn from_json(raw: &str) -> Result<Self, ManifestError> {
        let root = JsonValue::parse(raw)?;
        let obj = root.as_object().ok_or(ManifestError::InvalidField {
            field: "$",
            message: "root manifest must be a JSON object".to_owned(),
        })?;

        let schema_version = req_str(obj, "schemaVersion", "schemaVersion")?.to_owned();
        let id = parse_newtype::<SliceId>(req_str(obj, "id", "id")?, "id")?;
        let version = req_str(obj, "version", "version")?.to_owned();
        let implementation = SliceImpl::parse(req_str(obj, "implementation", "implementation")?)?;

        let service = parse_service(req_obj(obj, "service", "service")?)?;
        let storage = match obj.get("storage") {
            Some(v) => parse_storage(as_obj(v, "storage")?)?,
            None => StorageSpec::default(),
        };
        let messaging = match obj.get("messaging") {
            Some(v) => parse_messaging(as_obj(v, "messaging")?)?,
            None => KafkaSpec::default(),
        };
        let security = parse_security(req_obj(obj, "security", "security")?)?;
        let navigation = match obj.get("navigation") {
            Some(v) => parse_navigation(as_obj(v, "navigation")?)?,
            None => NavigationSpec::default(),
        };
        let widgets = match obj.get("widgets") {
            Some(v) => parse_widgets(as_arr(v, "widgets")?)?,
            None => Vec::new(),
        };
        let search = match obj.get("search") {
            Some(JsonValue::Null) | None => None,
            Some(v) => Some(parse_search(as_obj(v, "search")?)?),
        };

        Ok(Self {
            schema_version,
            id,
            version,
            implementation,
            service,
            storage,
            messaging,
            security,
            navigation,
            widgets,
            search,
        })
    }

    fn to_json_value(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schemaVersion".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        root.insert("id".to_owned(), JsonValue::String(self.id.as_str().to_owned()));
        root.insert("version".to_owned(), JsonValue::String(self.version.clone()));
        root.insert(
            "implementation".to_owned(),
            JsonValue::String(self.implementation.as_str().to_owned()),
        );
        root.insert("service".to_owned(), service_to_json(&self.service));
        root.insert("storage".to_owned(), storage_to_json(&self.storage));
        root.insert("messaging".to_owned(), messaging_to_json(&self.messaging));
        root.insert("security".to_owned(), security_to_json(&self.security));
        root.insert("navigation".to_owned(), navigation_to_json(&self.navigation));
        root.insert(
            "widgets".to_owned(),
            JsonValue::Array(self.widgets.iter().map(widget_to_json).collect()),
        );
        if let Some(search) = &self.search {
            root.insert("search".to_owned(), search_to_json(search));
        }
        JsonValue::Object(root)
    }
}

// ---------------------------------------------------------------------------
// JSON Serialization Helpers
// ---------------------------------------------------------------------------

fn service_to_json(svc: &ServiceSpec) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "transport".to_owned(),
        JsonValue::String(svc.transport.as_str().to_owned()),
    );
    if let Some(up) = &svc.upstream {
        obj.insert("upstream".to_owned(), JsonValue::String(up.clone()));
    }
    obj.insert(
        "mountPath".to_owned(),
        JsonValue::String(svc.mount_path.clone()),
    );
    obj.insert(
        "healthPath".to_owned(),
        JsonValue::String(svc.health_path.clone()),
    );
    if !svc.route_actions.is_empty() {
        let map: BTreeMap<String, JsonValue> = svc
            .route_actions
            .iter()
            .map(|(pattern, action)| (pattern.clone(), JsonValue::String(action.as_str().to_owned())))
            .collect();
        obj.insert("routeActions".to_owned(), JsonValue::Object(map));
    }
    JsonValue::Object(obj)
}

fn storage_to_json(storage: &StorageSpec) -> JsonValue {
    let mut obj = BTreeMap::new();
    if let Some(pg) = &storage.postgres {
        let mut pg_obj = BTreeMap::new();
        pg_obj.insert("schema".to_owned(), JsonValue::String(pg.schema.clone()));
        pg_obj.insert(
            "migrationsDir".to_owned(),
            JsonValue::String(pg.migrations_dir.clone()),
        );
        pg_obj.insert("outbox".to_owned(), JsonValue::Bool(pg.outbox));
        obj.insert("postgres".to_owned(), JsonValue::Object(pg_obj));
    }
    if let Some(vk) = &storage.valkey {
        let mut vk_obj = BTreeMap::new();
        vk_obj.insert("prefix".to_owned(), JsonValue::String(vk.prefix.clone()));
        vk_obj.insert(
            "features".to_owned(),
            JsonValue::Array(
                vk.features
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        obj.insert("valkey".to_owned(), JsonValue::Object(vk_obj));
    }
    JsonValue::Object(obj)
}

fn messaging_to_json(kafka: &KafkaSpec) -> JsonValue {
    let produces = kafka
        .produces
        .iter()
        .map(|p| {
            let mut m = BTreeMap::new();
            m.insert("topic".to_owned(), JsonValue::String(p.topic.as_str().to_owned()));
            m.insert("keyField".to_owned(), JsonValue::String(p.key_field.clone()));
            m.insert("schema".to_owned(), JsonValue::String(p.schema.clone()));
            m.insert("delivery".to_owned(), JsonValue::String(p.delivery.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let consumes = kafka
        .consumes
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("topic".to_owned(), JsonValue::String(c.topic.as_str().to_owned()));
            m.insert("groupId".to_owned(), JsonValue::String(c.group_id.clone()));
            m.insert("handler".to_owned(), JsonValue::String(c.handler.clone()));
            m.insert("dlq".to_owned(), JsonValue::String(c.dlq.as_str().to_owned()));
            m.insert(
                "idempotency".to_owned(),
                JsonValue::String(c.idempotency.clone()),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut kafka_obj = BTreeMap::new();
    kafka_obj.insert("produces".to_owned(), JsonValue::Array(produces));
    kafka_obj.insert("consumes".to_owned(), JsonValue::Array(consumes));

    let mut msg = BTreeMap::new();
    msg.insert("kafka".to_owned(), JsonValue::Object(kafka_obj));
    JsonValue::Object(msg)
}

fn security_to_json(sec: &SecuritySpec) -> JsonValue {
    let mut ap = BTreeMap::new();
    ap.insert(
        "allowAutonomous".to_owned(),
        JsonValue::Bool(sec.agent_policy.allow_autonomous),
    );
    ap.insert(
        "allowObo".to_owned(),
        JsonValue::Bool(sec.agent_policy.allow_obo),
    );
    ap.insert(
        "humanApprovalActions".to_owned(),
        JsonValue::Array(
            sec.agent_policy
                .human_approval_actions
                .iter()
                .map(|a| JsonValue::String(a.as_str().to_owned()))
                .collect(),
        ),
    );

    let mut obj = BTreeMap::new();
    obj.insert(
        "cedarPolicies".to_owned(),
        JsonValue::String(sec.cedar_policies.clone()),
    );
    obj.insert(
        "namespace".to_owned(),
        JsonValue::String(sec.namespace.clone()),
    );
    obj.insert("agentPolicy".to_owned(), JsonValue::Object(ap));
    JsonValue::Object(obj)
}

fn nav_item_to_json(item: &NavItemSpec) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("group".to_owned(), JsonValue::String(item.group.clone()));
    m.insert(
        "groupOrder".to_owned(),
        JsonValue::Number(f64::from(item.group_order)),
    );
    m.insert("id".to_owned(), JsonValue::String(item.id.clone()));
    m.insert("label".to_owned(), JsonValue::String(item.label.clone()));
    m.insert("icon".to_owned(), JsonValue::String(item.icon.clone()));
    m.insert("path".to_owned(), JsonValue::String(item.path.as_str().to_owned()));
    m.insert("order".to_owned(), JsonValue::Number(f64::from(item.order)));
    if let Some(badge) = &item.badge_topic {
        m.insert(
            "badgeTopic".to_owned(),
            JsonValue::String(badge.as_str().to_owned()),
        );
    }
    m.insert(
        "require".to_owned(),
        JsonValue::Array(
            item.require
                .iter()
                .map(|a| JsonValue::String(a.as_str().to_owned()))
                .collect(),
        ),
    );
    JsonValue::Object(m)
}

fn navigation_to_json(nav: &NavigationSpec) -> JsonValue {
    let routes = nav
        .routes
        .iter()
        .map(|r| {
            let mut comp = BTreeMap::new();
            comp.insert(
                "mode".to_owned(),
                JsonValue::String(r.composition.as_str().to_owned()),
            );

            let mut m = BTreeMap::new();
            m.insert(
                "pattern".to_owned(),
                JsonValue::String(r.pattern.as_str().to_owned()),
            );
            m.insert("screen".to_owned(), JsonValue::String(r.screen.clone()));
            m.insert("composition".to_owned(), JsonValue::Object(comp));
            if let Some(bc) = &r.breadcrumb {
                let mut b = BTreeMap::new();
                if let Some(parent) = &bc.parent {
                    b.insert("parent".to_owned(), JsonValue::String(parent.clone()));
                }
                b.insert("label".to_owned(), JsonValue::String(bc.label.clone()));
                if let Some(topic) = &bc.dynamic_title_topic {
                    b.insert(
                        "dynamicTitleTopic".to_owned(),
                        JsonValue::String(topic.as_str().to_owned()),
                    );
                }
                m.insert("breadcrumb".to_owned(), JsonValue::Object(b));
            }
            JsonValue::Object(m)
        })
        .collect();

    let mut obj = BTreeMap::new();
    obj.insert(
        "topNav".to_owned(),
        JsonValue::Array(nav.top_nav.iter().map(nav_item_to_json).collect()),
    );
    obj.insert(
        "sideNav".to_owned(),
        JsonValue::Array(nav.side_nav.iter().map(nav_item_to_json).collect()),
    );
    obj.insert("routes".to_owned(), JsonValue::Array(routes));
    JsonValue::Object(obj)
}

fn widget_to_json(w: &WidgetSpec) -> JsonValue {
    let mut sizing = BTreeMap::new();
    sizing.insert("zoomable".to_owned(), JsonValue::Bool(w.sizing.zoomable));
    sizing.insert(
        "minCols".to_owned(),
        JsonValue::Number(f64::from(w.sizing.min_cols)),
    );
    sizing.insert(
        "preferredHeight".to_owned(),
        JsonValue::String(w.sizing.preferred_height.clone()),
    );

    let mut m = BTreeMap::new();
    m.insert("id".to_owned(), JsonValue::String(w.id.clone()));
    m.insert(
        "runtime".to_owned(),
        JsonValue::String(w.runtime.as_str().to_owned()),
    );
    m.insert("tag".to_owned(), JsonValue::String(w.tag.as_str().to_owned()));
    m.insert("entry".to_owned(), JsonValue::String(w.entry.clone()));
    m.insert(
        "require".to_owned(),
        JsonValue::Array(
            w.require
                .iter()
                .map(|a| JsonValue::String(a.as_str().to_owned()))
                .collect(),
        ),
    );
    m.insert("sizing".to_owned(), JsonValue::Object(sizing));
    m.insert(
        "attrs".to_owned(),
        JsonValue::Array(w.attrs.iter().cloned().map(JsonValue::String).collect()),
    );
    m.insert(
        "commands".to_owned(),
        JsonValue::Array(
            w.commands
                .iter()
                .map(|t| JsonValue::String(t.as_str().to_owned()))
                .collect(),
        ),
    );
    m.insert(
        "eventsEmitted".to_owned(),
        JsonValue::Array(
            w.events_emitted
                .iter()
                .map(|t| JsonValue::String(t.as_str().to_owned()))
                .collect(),
        ),
    );
    m.insert(
        "eventsConsumed".to_owned(),
        JsonValue::Array(
            w.events_consumed
                .iter()
                .map(|t| JsonValue::String(t.as_str().to_owned()))
                .collect(),
        ),
    );
    if !w.persona_affinities.is_empty() {
        m.insert(
            "personaAffinities".to_owned(),
            JsonValue::Array(
                w.persona_affinities
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
    }
    JsonValue::Object(m)
}

fn search_to_json(s: &SearchSpec) -> JsonValue {
    let mut ingest = BTreeMap::new();
    ingest.insert("mode".to_owned(), JsonValue::String("cdc".to_owned()));
    ingest.insert(
        "kafkaTopic".to_owned(),
        JsonValue::String(s.kafka_topic.as_str().to_owned()),
    );
    ingest.insert(
        "snapshotPath".to_owned(),
        JsonValue::String(s.snapshot_path.clone()),
    );

    let mut fields = BTreeMap::new();
    for f in &s.fields {
        let mut fo = BTreeMap::new();
        fo.insert("source".to_owned(), JsonValue::String(f.source.clone()));
        fo.insert("dense".to_owned(), JsonValue::Bool(f.dense));
        fo.insert("sparse".to_owned(), JsonValue::Bool(f.sparse));
        fo.insert("boost".to_owned(), JsonValue::Number(f.boost));
        fields.insert(f.name.clone(), JsonValue::Object(fo));
    }

    let facets = s
        .facets
        .iter()
        .map(|fc| {
            let mut m = BTreeMap::new();
            m.insert("name".to_owned(), JsonValue::String(fc.name.clone()));
            m.insert("type".to_owned(), JsonValue::String(fc.facet_type.clone()));
            m.insert("label".to_owned(), JsonValue::String(fc.label.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let mut acl = BTreeMap::new();
    acl.insert(
        "cedarAction".to_owned(),
        JsonValue::String(s.acl_action.as_str().to_owned()),
    );
    acl.insert(
        "principalField".to_owned(),
        JsonValue::String("allowed_principals".to_owned()),
    );

    let mut deep_link = BTreeMap::new();
    deep_link.insert(
        "route".to_owned(),
        JsonValue::String(s.deep_link_route.as_str().to_owned()),
    );
    if let Some(w) = &s.deep_link_widget {
        let mut wo = BTreeMap::new();
        wo.insert("mfe".to_owned(), JsonValue::String(w.mfe.clone()));
        let attrs = w
            .attrs
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
            .collect();
        wo.insert("attrs".to_owned(), JsonValue::Object(attrs));
        deep_link.insert("widget".to_owned(), JsonValue::Object(wo));
    }
    deep_link.insert(
        "drawerSupported".to_owned(),
        JsonValue::Bool(s.drawer_supported),
    );

    let mut obj = BTreeMap::new();
    obj.insert(
        "entityType".to_owned(),
        JsonValue::String(s.entity_type.clone()),
    );
    obj.insert(
        "displayName".to_owned(),
        JsonValue::String(s.display_name.clone()),
    );
    obj.insert("ingest".to_owned(), JsonValue::Object(ingest));
    obj.insert("fields".to_owned(), JsonValue::Object(fields));
    obj.insert("facets".to_owned(), JsonValue::Array(facets));
    obj.insert("acl".to_owned(), JsonValue::Object(acl));
    obj.insert("deepLink".to_owned(), JsonValue::Object(deep_link));
    JsonValue::Object(obj)
}

// ---------------------------------------------------------------------------
// JSON Deserialization Helpers
// ---------------------------------------------------------------------------

fn as_obj<'a>(
    v: &'a JsonValue,
    field: &'static str,
) -> Result<&'a BTreeMap<String, JsonValue>, ManifestError> {
    v.as_object().ok_or(ManifestError::InvalidField {
        field,
        message: "expected JSON object".to_owned(),
    })
}

fn as_arr<'a>(v: &'a JsonValue, field: &'static str) -> Result<&'a [JsonValue], ManifestError> {
    v.as_array().ok_or(ManifestError::InvalidField {
        field,
        message: "expected JSON array".to_owned(),
    })
}

fn req_obj<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    field: &'static str,
) -> Result<&'a BTreeMap<String, JsonValue>, ManifestError> {
    let val = map.get(key).ok_or(ManifestError::MissingField { field })?;
    as_obj(val, field)
}

fn req_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    field: &'static str,
) -> Result<&'a str, ManifestError> {
    let val = map.get(key).ok_or(ManifestError::MissingField { field })?;
    val.as_str().ok_or(ManifestError::InvalidField {
        field,
        message: "expected JSON string".to_owned(),
    })
}

fn opt_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    field: &'static str,
) -> Result<Option<&'a str>, ManifestError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or(ManifestError::InvalidField {
            field,
            message: "expected JSON string".to_owned(),
        }),
    }
}

fn req_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    field: &'static str,
) -> Result<bool, ManifestError> {
    let val = map.get(key).ok_or(ManifestError::MissingField { field })?;
    val.as_bool().ok_or(ManifestError::InvalidField {
        field,
        message: "expected JSON boolean".to_owned(),
    })
}

fn opt_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    default: bool,
    field: &'static str,
) -> Result<bool, ManifestError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => v.as_bool().ok_or(ManifestError::InvalidField {
            field,
            message: "expected JSON boolean".to_owned(),
        }),
    }
}

fn opt_u32(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    default: u32,
    field: &'static str,
) -> Result<u32, ManifestError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => {
            let n = v.as_f64().ok_or(ManifestError::InvalidField {
                field,
                message: "expected non-negative integer".to_owned(),
            })?;
            if !n.is_finite() || n < 0.0 || n > f64::from(u32::MAX) || n.fract() != 0.0 {
                return Err(ManifestError::InvalidField {
                    field,
                    message: format!("invalid u32 value {n}"),
                });
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Ok(n as u32)
        }
    }
}

fn opt_str_vec(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    field: &'static str,
) -> Result<Vec<String>, ManifestError> {
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    as_arr(val, field)?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or(ManifestError::InvalidField {
                    field,
                    message: "expected array of strings".to_owned(),
                })
        })
        .collect()
}

fn parse_newtype<T>(raw: &str, field: &'static str) -> Result<T, ManifestError>
where
    T: TryFrom<&'static str, Error = TypeError> + std::str::FromStr<Err = TypeError>,
{
    raw.parse::<T>().map_err(|err| ManifestError::InvalidField {
        field,
        message: err.to_string(),
    })
}

fn opt_newtype_vec<T>(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    field: &'static str,
) -> Result<Vec<T>, ManifestError>
where
    T: std::str::FromStr<Err = TypeError>,
{
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    as_arr(val, field)?
        .iter()
        .map(|item| {
            let raw = item.as_str().ok_or(ManifestError::InvalidField {
                field,
                message: "expected array of strings".to_owned(),
            })?;
            raw.parse::<T>().map_err(|err| ManifestError::InvalidField {
                field,
                message: err.to_string(),
            })
        })
        .collect()
}

fn parse_service(obj: &BTreeMap<String, JsonValue>) -> Result<ServiceSpec, ManifestError> {
    let transport = ServiceTransport::parse(req_str(obj, "transport", "service.transport")?)?;
    let upstream = opt_str(obj, "upstream", "service.upstream")?.map(str::to_owned);
    let mount_path = req_str(obj, "mountPath", "service.mountPath")?.to_owned();
    let health_path = opt_str(obj, "healthPath", "service.healthPath")?
        .unwrap_or("/healthz")
        .to_owned();
    let route_actions = match obj.get("routeActions") {
        None | Some(JsonValue::Null) => BTreeMap::new(),
        Some(v) => as_obj(v, "service.routeActions")?
            .iter()
            .map(|(pattern, val)| {
                let raw_action = val.as_str().ok_or(ManifestError::InvalidField {
                    field: "service.routeActions",
                    message: format!("route action for '{pattern}' must be a string"),
                })?;
                let action = ActionName::parse(raw_action).map_err(|err| {
                    ManifestError::InvalidField {
                        field: "service.routeActions",
                        message: err.to_string(),
                    }
                })?;
                Ok((pattern.clone(), action))
            })
            .collect::<Result<BTreeMap<_, _>, ManifestError>>()?,
    };
    Ok(ServiceSpec {
        transport,
        upstream,
        mount_path,
        health_path,
        route_actions,
    })
}

fn parse_storage(obj: &BTreeMap<String, JsonValue>) -> Result<StorageSpec, ManifestError> {
    let postgres = match obj.get("postgres") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let pg = as_obj(v, "storage.postgres")?;
            Some(PostgresSpec {
                schema: req_str(pg, "schema", "storage.postgres.schema")?.to_owned(),
                migrations_dir: opt_str(pg, "migrationsDir", "storage.postgres.migrationsDir")?
                    .unwrap_or("./migrations")
                    .to_owned(),
                outbox: opt_bool(pg, "outbox", true, "storage.postgres.outbox")?,
            })
        }
    };
    let valkey = match obj.get("valkey") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let vk = as_obj(v, "storage.valkey")?;
            Some(ValkeySpec {
                prefix: req_str(vk, "prefix", "storage.valkey.prefix")?.to_owned(),
                features: opt_str_vec(vk, "features", "storage.valkey.features")?,
            })
        }
    };
    Ok(StorageSpec { postgres, valkey })
}

fn parse_messaging(obj: &BTreeMap<String, JsonValue>) -> Result<KafkaSpec, ManifestError> {
    let kafka_obj = match obj.get("kafka") {
        Some(v) => as_obj(v, "messaging.kafka")?,
        None => obj,
    };

    let produces = match kafka_obj.get("produces") {
        None => Vec::new(),
        Some(v) => as_arr(v, "messaging.kafka.produces")?
            .iter()
            .map(|item| {
                let m = as_obj(item, "messaging.kafka.produces[]")?;
                Ok(KafkaProduceSpec {
                    topic: parse_newtype::<TopicName>(
                        req_str(m, "topic", "messaging.kafka.produces[].topic")?,
                        "messaging.kafka.produces[].topic",
                    )?,
                    key_field: opt_str(m, "keyField", "messaging.kafka.produces[].keyField")?
                        .unwrap_or("id")
                        .to_owned(),
                    schema: opt_str(m, "schema", "messaging.kafka.produces[].schema")?
                        .unwrap_or("")
                        .to_owned(),
                    delivery: opt_str(m, "delivery", "messaging.kafka.produces[].delivery")?
                        .unwrap_or("outbox")
                        .to_owned(),
                })
            })
            .collect::<Result<Vec<_>, ManifestError>>()?,
    };

    let consumes = match kafka_obj.get("consumes") {
        None => Vec::new(),
        Some(v) => as_arr(v, "messaging.kafka.consumes")?
            .iter()
            .map(|item| {
                let m = as_obj(item, "messaging.kafka.consumes[]")?;
                Ok(KafkaConsumeSpec {
                    topic: parse_newtype::<TopicName>(
                        req_str(m, "topic", "messaging.kafka.consumes[].topic")?,
                        "messaging.kafka.consumes[].topic",
                    )?,
                    group_id: req_str(m, "groupId", "messaging.kafka.consumes[].groupId")?
                        .to_owned(),
                    handler: req_str(m, "handler", "messaging.kafka.consumes[].handler")?
                        .to_owned(),
                    dlq: parse_newtype::<TopicName>(
                        req_str(m, "dlq", "messaging.kafka.consumes[].dlq")?,
                        "messaging.kafka.consumes[].dlq",
                    )?,
                    idempotency: opt_str(
                        m,
                        "idempotency",
                        "messaging.kafka.consumes[].idempotency",
                    )?
                    .unwrap_or("postgres")
                    .to_owned(),
                })
            })
            .collect::<Result<Vec<_>, ManifestError>>()?,
    };

    Ok(KafkaSpec { produces, consumes })
}

fn parse_security(obj: &BTreeMap<String, JsonValue>) -> Result<SecuritySpec, ManifestError> {
    let cedar_policies = req_str(obj, "cedarPolicies", "security.cedarPolicies")?.to_owned();
    let namespace = req_str(obj, "namespace", "security.namespace")?.to_owned();
    let ap_obj = req_obj(obj, "agentPolicy", "security.agentPolicy")?;
    let agent_policy = AgentPolicy {
        allow_autonomous: req_bool(
            ap_obj,
            "allowAutonomous",
            "security.agentPolicy.allowAutonomous",
        )?,
        allow_obo: req_bool(ap_obj, "allowObo", "security.agentPolicy.allowObo")?,
        human_approval_actions: opt_newtype_vec::<ActionName>(
            ap_obj,
            "humanApprovalActions",
            "security.agentPolicy.humanApprovalActions",
        )?,
    };
    Ok(SecuritySpec {
        cedar_policies,
        namespace,
        agent_policy,
    })
}

fn parse_nav_item(v: &JsonValue) -> Result<NavItemSpec, ManifestError> {
    let m = as_obj(v, "navigation.navItem")?;
    let badge_topic = match opt_str(m, "badgeTopic", "navigation.navItem.badgeTopic")? {
        Some(raw) => Some(parse_newtype::<BusTopic>(
            raw,
            "navigation.navItem.badgeTopic",
        )?),
        None => None,
    };
    Ok(NavItemSpec {
        group: req_str(m, "group", "navigation.navItem.group")?.to_owned(),
        group_order: opt_u32(m, "groupOrder", 100, "navigation.navItem.groupOrder")?,
        id: req_str(m, "id", "navigation.navItem.id")?.to_owned(),
        label: req_str(m, "label", "navigation.navItem.label")?.to_owned(),
        icon: opt_str(m, "icon", "navigation.navItem.icon")?
            .unwrap_or("")
            .to_owned(),
        path: parse_newtype::<RoutePattern>(
            req_str(m, "path", "navigation.navItem.path")?,
            "navigation.navItem.path",
        )?,
        order: opt_u32(m, "order", 100, "navigation.navItem.order")?,
        badge_topic,
        require: opt_newtype_vec::<ActionName>(m, "require", "navigation.navItem.require")?,
    })
}

fn parse_navigation(obj: &BTreeMap<String, JsonValue>) -> Result<NavigationSpec, ManifestError> {
    let top_nav = match obj.get("topNav") {
        None => Vec::new(),
        Some(v) => as_arr(v, "navigation.topNav")?
            .iter()
            .map(parse_nav_item)
            .collect::<Result<Vec<_>, ManifestError>>()?,
    };
    let side_nav = match obj.get("sideNav") {
        None => Vec::new(),
        Some(v) => as_arr(v, "navigation.sideNav")?
            .iter()
            .map(parse_nav_item)
            .collect::<Result<Vec<_>, ManifestError>>()?,
    };
    let routes = match obj.get("routes") {
        None => Vec::new(),
        Some(v) => as_arr(v, "navigation.routes")?
            .iter()
            .map(|item| {
                let m = as_obj(item, "navigation.routes[]")?;
                let comp_val = m
                    .get("composition")
                    .ok_or(ManifestError::MissingField {
                        field: "navigation.routes[].composition",
                    })?;
                let composition = match comp_val {
                    JsonValue::String(s) => CompositionPolicy::parse(s)?,
                    JsonValue::Object(co) => CompositionPolicy::parse(req_str(
                        co,
                        "mode",
                        "navigation.routes[].composition.mode",
                    )?)?,
                    _ => {
                        return Err(ManifestError::InvalidField {
                            field: "navigation.routes[].composition",
                            message: "expected string or object with 'mode'".to_owned(),
                        });
                    }
                };
                let breadcrumb = match m.get("breadcrumb") {
                    None | Some(JsonValue::Null) => None,
                    Some(bv) => {
                        let bo = as_obj(bv, "navigation.routes[].breadcrumb")?;
                        let dynamic_title_topic = match opt_str(
                            bo,
                            "dynamicTitleTopic",
                            "navigation.routes[].breadcrumb.dynamicTitleTopic",
                        )? {
                            Some(raw) => Some(parse_newtype::<BusTopic>(
                                raw,
                                "navigation.routes[].breadcrumb.dynamicTitleTopic",
                            )?),
                            None => None,
                        };
                        Some(BreadcrumbSpec {
                            parent: opt_str(bo, "parent", "navigation.routes[].breadcrumb.parent")?
                                .map(str::to_owned),
                            label: req_str(bo, "label", "navigation.routes[].breadcrumb.label")?
                                .to_owned(),
                            dynamic_title_topic,
                        })
                    }
                };
                Ok(RouteSpec {
                    pattern: parse_newtype::<RoutePattern>(
                        req_str(m, "pattern", "navigation.routes[].pattern")?,
                        "navigation.routes[].pattern",
                    )?,
                    screen: req_str(m, "screen", "navigation.routes[].screen")?.to_owned(),
                    composition,
                    breadcrumb,
                })
            })
            .collect::<Result<Vec<_>, ManifestError>>()?,
    };

    Ok(NavigationSpec {
        top_nav,
        side_nav,
        routes,
    })
}

fn parse_widgets(items: &[JsonValue]) -> Result<Vec<WidgetSpec>, ManifestError> {
    items
        .iter()
        .map(|item| {
            let m = as_obj(item, "widgets[]")?;
            let sizing = match m.get("sizing") {
                None | Some(JsonValue::Null) => WidgetSizing::default(),
                Some(sv) => {
                    let so = as_obj(sv, "widgets[].sizing")?;
                    let min_cols_u32 = opt_u32(so, "minCols", 4, "widgets[].sizing.minCols")?;
                    let min_cols =
                        u8::try_from(min_cols_u32).map_err(|_| ManifestError::InvalidField {
                            field: "widgets[].sizing.minCols",
                            message: format!("minCols {min_cols_u32} exceeds u8 range"),
                        })?;
                    WidgetSizing {
                        zoomable: opt_bool(so, "zoomable", false, "widgets[].sizing.zoomable")?,
                        min_cols,
                        preferred_height: opt_str(
                            so,
                            "preferredHeight",
                            "widgets[].sizing.preferredHeight",
                        )?
                        .unwrap_or("320px")
                        .to_owned(),
                    }
                }
            };

            Ok(WidgetSpec {
                id: req_str(m, "id", "widgets[].id")?.to_owned(),
                runtime: WidgetRuntime::parse(req_str(m, "runtime", "widgets[].runtime")?)?,
                tag: parse_newtype::<WidgetTag>(
                    req_str(m, "tag", "widgets[].tag")?,
                    "widgets[].tag",
                )?,
                entry: req_str(m, "entry", "widgets[].entry")?.to_owned(),
                require: opt_newtype_vec::<ActionName>(m, "require", "widgets[].require")?,
                sizing,
                attrs: opt_str_vec(m, "attrs", "widgets[].attrs")?,
                commands: opt_newtype_vec::<BusTopic>(m, "commands", "widgets[].commands")?,
                events_emitted: opt_newtype_vec::<BusTopic>(
                    m,
                    "eventsEmitted",
                    "widgets[].eventsEmitted",
                )?,
                events_consumed: opt_newtype_vec::<BusTopic>(
                    m,
                    "eventsConsumed",
                    "widgets[].eventsConsumed",
                )?,
                persona_affinities: opt_str_vec(
                    m,
                    "personaAffinities",
                    "widgets[].personaAffinities",
                )?,
            })
        })
        .collect()
}

fn parse_search(obj: &BTreeMap<String, JsonValue>) -> Result<SearchSpec, ManifestError> {
    let entity_type = req_str(obj, "entityType", "search.entityType")?.to_owned();
    let display_name = req_str(obj, "displayName", "search.displayName")?.to_owned();

    let (kafka_topic, snapshot_path) = if let Some(ingest_val) = obj.get("ingest") {
        let ingest = as_obj(ingest_val, "search.ingest")?;
        (
            parse_newtype::<TopicName>(
                req_str(ingest, "kafkaTopic", "search.ingest.kafkaTopic")?,
                "search.ingest.kafkaTopic",
            )?,
            req_str(ingest, "snapshotPath", "search.ingest.snapshotPath")?.to_owned(),
        )
    } else {
        (
            parse_newtype::<TopicName>(
                req_str(obj, "kafkaTopic", "search.kafkaTopic")?,
                "search.kafkaTopic",
            )?,
            req_str(obj, "snapshotPath", "search.snapshotPath")?.to_owned(),
        )
    };

    let fields = match obj.get("fields") {
        None => Vec::new(),
        Some(JsonValue::Object(fmap)) => fmap
            .iter()
            .map(|(name, fv)| {
                let fo = as_obj(fv, "search.fields.<name>")?;
                let boost = fo
                    .get("boost")
                    .and_then(JsonValue::as_f64)
                    .unwrap_or(1.0);
                Ok(SearchFieldSpec {
                    name: name.clone(),
                    source: req_str(fo, "source", "search.fields.<name>.source")?.to_owned(),
                    dense: opt_bool(fo, "dense", true, "search.fields.<name>.dense")?,
                    sparse: opt_bool(fo, "sparse", true, "search.fields.<name>.sparse")?,
                    boost,
                })
            })
            .collect::<Result<Vec<_>, ManifestError>>()?,
        Some(_) => {
            return Err(ManifestError::InvalidField {
                field: "search.fields",
                message: "expected JSON object mapping field names to field specs".to_owned(),
            });
        }
    };

    let facets = match obj.get("facets") {
        None => Vec::new(),
        Some(v) => as_arr(v, "search.facets")?
            .iter()
            .map(|item| {
                let m = as_obj(item, "search.facets[]")?;
                Ok(SearchFacetSpec {
                    name: req_str(m, "name", "search.facets[].name")?.to_owned(),
                    facet_type: req_str(m, "type", "search.facets[].type")?.to_owned(),
                    label: req_str(m, "label", "search.facets[].label")?.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, ManifestError>>()?,
    };

    let acl_action = if let Some(acl_val) = obj.get("acl") {
        let acl = as_obj(acl_val, "search.acl")?;
        parse_newtype::<ActionName>(
            req_str(acl, "cedarAction", "search.acl.cedarAction")?,
            "search.acl.cedarAction",
        )?
    } else {
        parse_newtype::<ActionName>(
            req_str(obj, "aclAction", "search.aclAction")?,
            "search.aclAction",
        )?
    };

    let dl = req_obj(obj, "deepLink", "search.deepLink")?;
    let deep_link_route = parse_newtype::<RoutePattern>(
        req_str(dl, "route", "search.deepLink.route")?,
        "search.deepLink.route",
    )?;
    let deep_link_widget = match dl.get("widget") {
        None | Some(JsonValue::Null) => None,
        Some(wv) => {
            let wo = as_obj(wv, "search.deepLink.widget")?;
            let mut attrs = BTreeMap::new();
            if let Some(av) = wo.get("attrs") {
                for (k, v) in as_obj(av, "search.deepLink.widget.attrs")? {
                    let s = v.as_str().ok_or(ManifestError::InvalidField {
                        field: "search.deepLink.widget.attrs",
                        message: "attribute values must be strings".to_owned(),
                    })?;
                    attrs.insert(k.clone(), s.to_owned());
                }
            }
            Some(SearchDeepLinkWidget {
                mfe: req_str(wo, "mfe", "search.deepLink.widget.mfe")?.to_owned(),
                attrs,
            })
        }
    };
    let drawer_supported = opt_bool(
        dl,
        "drawerSupported",
        false,
        "search.deepLink.drawerSupported",
    )?;

    Ok(SearchSpec {
        entity_type,
        display_name,
        kafka_topic,
        snapshot_path,
        fields,
        facets,
        acl_action,
        deep_link_route,
        deep_link_widget,
        drawer_supported,
    })
}

impl CapabilityManifest {
    /// Resolves this slice's primary Cedar read/view action from manifest widgets or navigation.
    pub fn view_action(&self) -> ActionName {
        self.widgets
            .iter()
            .flat_map(|w| w.require.iter())
            .chain(self.navigation.side_nav.iter().flat_map(|n| n.require.iter()))
            .chain(self.navigation.top_nav.iter().flat_map(|n| n.require.iter()))
            .next()
            .cloned()
            .unwrap_or_else(|| ActionName::parse("Action::QueryPaged").expect("valid fallback action"))
    }

    /// Resolves this slice's default write/mutation Cedar action (used to compute `X-Portico-Can-Write`
    /// and to gate generic `POST`/`PUT`/`PATCH`/`DELETE` requests when no explicit `routeActions`
    /// pattern matches).
    pub fn default_write_action(&self) -> Option<ActionName> {
        self.security
            .agent_policy
            .human_approval_actions
            .first()
            .cloned()
            .or_else(|| {
                self.service
                    .route_actions
                    .iter()
                    .find(|(pat, _)| {
                        let m = pat.split_whitespace().next().unwrap_or("");
                        matches!(m, "POST" | "PUT" | "PATCH" | "DELETE")
                    })
                    .map(|(_, action)| action.clone())
            })
    }

    /// Resolves the Cedar `ActionName` required to proxy `(method, sub_path)` to this slice.
    ///
    /// Matches `service.route_actions` patterns (`"METHOD /seg/*/seg"` or `":param"`) preferring
    /// exact literal segment matches over wildcards; falls back to `default_write_action()` for
    /// mutating HTTP methods and `view_action()` for read-only methods.
    pub fn resolve_route_action(&self, method: &str, sub_path: &str) -> ActionName {
        let verb = method.trim().to_ascii_uppercase();
        let path_only = sub_path.split('?').next().unwrap_or(sub_path);
        let req_segs: Vec<&str> = path_only
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        let matched = self
            .service
            .route_actions
            .iter()
            .filter_map(|(pattern, action)| {
                let mut parts = pattern.split_whitespace();
                let pat_verb = parts.next()?.to_ascii_uppercase();
                let pat_path = parts.next()?;
                if pat_verb != verb && pat_verb != "*" {
                    return None;
                }
                let pat_segs: Vec<&str> = pat_path
                    .trim_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect();
                if pat_segs.len() != req_segs.len() {
                    return None;
                }
                let mut exact_score = 0usize;
                for (p, r) in pat_segs.iter().zip(req_segs.iter()) {
                    if *p == "*" || p.starts_with(':') {
                        continue;
                    }
                    if *p == *r {
                        exact_score += 1;
                    } else {
                        return None;
                    }
                }
                Some((exact_score, action))
            })
            .max_by_key(|(score, _)| *score)
            .map(|(_, action)| action.clone());

        if let Some(action) = matched {
            return action;
        }

        if matches!(verb.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            self.default_write_action().unwrap_or_else(|| {
                ActionName::parse("Action::Mutate").expect("valid constant fallback action")
            })
        } else {
            self.view_action()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL_MANIFEST_JSON: &str = r#"{
      "schemaVersion": "1.0",
      "id": "access_requests",
      "version": "1.2.0",
      "implementation": "roc",
      "service": {
        "transport": "connect",
        "upstream": "http://access-requests-svc.internal:8080",
        "mountPath": "/mfe/access_requests",
        "healthPath": "/healthz"
      },
      "storage": {
        "postgres": {
          "schema": "slice_access_requests",
          "migrationsDir": "./migrations",
          "outbox": true
        },
        "valkey": {
          "prefix": "portico:s:access_requests:",
          "features": ["cache", "pubsub", "idempotency"]
        }
      },
      "messaging": {
        "kafka": {
          "produces": [
            {
              "topic": "portico.access_requests.approved.v1",
              "keyField": "request_id",
              "schema": "./schemas/access_approved.v1.proto",
              "delivery": "outbox"
            }
          ],
          "consumes": [
            {
              "topic": "portico.catalog.dataset.updated.v1",
              "groupId": "portico.cg.access_requests.catalog_sync",
              "handler": "on_dataset_updated",
              "dlq": "portico.dlq.access_requests",
              "idempotency": "postgres"
            }
          ]
        }
      },
      "security": {
        "cedarPolicies": "./policies/access_requests.cedar",
        "namespace": "access_requests",
        "agentPolicy": {
          "allowAutonomous": false,
          "allowObo": true,
          "humanApprovalActions": ["Action::ApproveAccess", "Action::Export"]
        }
      },
      "navigation": {
        "topNav": [],
        "sideNav": [
          {
            "group": "Govern",
            "groupOrder": 20,
            "id": "access-queue",
            "label": "Access Reviews",
            "icon": "shield",
            "path": "/govern/access-requests",
            "order": 15,
            "badgeTopic": "portico.event.v1.access_pending_count",
            "require": ["Action::ViewAccessQueue"]
          }
        ],
        "routes": [
          {
            "pattern": "/govern/access-requests/:requestId",
            "screen": "access-detail",
            "composition": { "mode": "fixed" },
            "breadcrumb": {
              "parent": "access-queue",
              "label": "{requestId}",
              "dynamicTitleTopic": "portico.event.v1.route_meta"
            }
          }
        ]
      },
      "widgets": [
        {
          "id": "access-request-card",
          "runtime": "roc-wc",
          "tag": "portico-access-request-card",
          "entry": "/mfe/access_requests/static/AccessRequestCard.js",
          "require": ["Action::ViewAccessQueue"],
          "sizing": { "zoomable": false, "minCols": 4, "preferredHeight": "340px" },
          "attrs": ["request-id", "api-base", "display-mode"],
          "commands": ["portico.cmd.v1.approve_access"],
          "eventsEmitted": ["portico.event.v1.access_approved", "portico.event.v1.toast"],
          "eventsConsumed": ["portico.event.v1.role_changed"]
        }
      ],
      "search": {
        "entityType": "access_request",
        "displayName": "Access Requests",
        "ingest": {
          "mode": "cdc",
          "kafkaTopic": "portico.search.access_requests.v1",
          "snapshotPath": "/internal/search/snapshot"
        },
        "fields": {
          "title": { "source": "dataset_name", "dense": true, "sparse": true, "boost": 3.0 },
          "body": { "source": "justification", "dense": true, "sparse": true, "boost": 1.0 },
          "keywords": { "source": "request_id", "dense": false, "sparse": true, "boost": 2.0 }
        },
        "facets": [
          { "name": "status", "type": "keyword", "label": "Status" },
          { "name": "updated_at", "type": "datetime", "label": "Updated" }
        ],
        "acl": {
          "cedarAction": "Action::ViewAccessQueue",
          "principalField": "allowed_principals"
        },
        "deepLink": {
          "route": "/govern/access-requests/{id}",
          "widget": { "mfe": "access-request-card", "attrs": { "request-id": "{id}" } },
          "drawerSupported": true
        }
      }
    }"#;

    #[test]
    fn canonical_manifest_round_trips_and_passes_fitness_validation() {
        let parsed =
            CapabilityManifest::from_json(CANONICAL_MANIFEST_JSON).expect("canonical JSON parses");
        assert!(parsed.validate_manifest().is_empty());
        assert!(!parsed.widgets[0].sizing.zoomable);

        let serialized = parsed.to_json_pretty();
        let reparsed =
            CapabilityManifest::from_json(&serialized).expect("pretty JSON reparses losslessly");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn manifest_validator_catches_all_isolation_violations() {
        let mut manifest =
            CapabilityManifest::from_json(CANONICAL_MANIFEST_JSON).expect("valid baseline");

        // Break Postgres schema, Valkey prefix, Kafka produce, Kafka consume DLQ, Cedar namespace
        manifest.storage.postgres.as_mut().unwrap().schema = "slice_other_slice".to_owned();
        manifest.storage.valkey.as_mut().unwrap().prefix = "portico:s:wrong:".to_owned();
        manifest.messaging.produces[0].topic =
            TopicName::parse("portico.other_slice.stolen.v1").unwrap();
        manifest.messaging.consumes[0].dlq = TopicName::parse("portico.dlq.other_slice").unwrap();
        manifest.security.namespace = "other_slice".to_owned();
        manifest.widgets[0].entry = "   ".to_owned();

        let violations = manifest.validate_manifest();
        assert_eq!(violations.len(), 6);
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ManifestViolation::PostgresSchemaMismatch { .. }))
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ManifestViolation::ValkeyPrefixMismatch { .. }))
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ManifestViolation::KafkaProduceTopicPrefix { .. }))
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ManifestViolation::KafkaConsumeDlqPrefix { .. }))
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ManifestViolation::SecurityNamespaceMismatch { .. }))
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ManifestViolation::InvalidWidget { .. }))
        );
    }

    #[test]
    fn service_route_actions_round_trip_and_resolve_wildcards_and_fallbacks() {
        let mut manifest =
            CapabilityManifest::from_json(CANONICAL_MANIFEST_JSON).expect("valid baseline");
        manifest.service.route_actions.insert(
            "POST /orders/*/toggle".to_owned(),
            ActionName::parse("Action::PauseAlgo").unwrap(),
        );
        manifest.service.route_actions.insert(
            "POST /orders".to_owned(),
            ActionName::parse("Action::CreateAlgoOrder").unwrap(),
        );
        manifest.service.route_actions.insert(
            "POST /orders/special/toggle".to_owned(),
            ActionName::parse("Action::SpecialToggle").unwrap(),
        );

        let serialized = manifest.to_json_pretty();
        assert!(serialized.contains("\"routeActions\""));
        let reparsed = CapabilityManifest::from_json(&serialized).expect("reparse with routeActions");
        assert_eq!(manifest, reparsed);

        // Exact match wins over wildcard match
        assert_eq!(
            reparsed.resolve_route_action("POST", "/orders/special/toggle").as_str(),
            "Action::SpecialToggle"
        );
        assert_eq!(
            reparsed.resolve_route_action("POST", "/orders/ALG-401/toggle?principal=alice").as_str(),
            "Action::PauseAlgo"
        );
        assert_eq!(
            reparsed.resolve_route_action("POST", "/orders").as_str(),
            "Action::CreateAlgoOrder"
        );
        // Safe reads fall back to widget/nav view_action
        assert_eq!(
            reparsed.resolve_route_action("GET", "/fragment?symbol=NVDA").as_str(),
            "Action::ViewAccessQueue"
        );
        // Unmapped mutations fall back to human_approval_actions[0]
        assert_eq!(
            reparsed.resolve_route_action("DELETE", "/orders/ALG-401").as_str(),
            "Action::ApproveAccess"
        );
    }

    #[test]
    fn widget_persona_affinities_defaults_empty_and_roundtrips_when_present() {
        let mut manifest =
            CapabilityManifest::from_json(CANONICAL_MANIFEST_JSON).expect("valid baseline");
        assert!(manifest.widgets[0].persona_affinities.is_empty());
        assert!(!manifest.to_json_pretty().contains("\"personaAffinities\""));

        manifest.widgets[0].persona_affinities =
            vec!["data_owner".to_owned(), "data_governor".to_owned()];
        let serialized = manifest.to_json_pretty();
        assert!(serialized.contains("\"personaAffinities\""));
        let reparsed =
            CapabilityManifest::from_json(&serialized).expect("reparse with personaAffinities");
        assert_eq!(
            reparsed.widgets[0].persona_affinities,
            vec!["data_owner".to_owned(), "data_governor".to_owned()]
        );
    }
}
