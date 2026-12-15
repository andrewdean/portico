//! Parse-don't-validate CLI ADTs, pure file/manifest planners, and thin filesystem executor.
//!
//! All generation logic produces pure `Vec<PlannedFile>` values with zero I/O, making
//! dry-run previews and deterministic unit testing trivial.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use portico_core::{
    ActionName, CapabilityManifest, CompositionPolicy, DomainScope, PersonaId, RoleName,
    RoutePattern, ServiceTransport, SliceId, SliceImpl, VisualAccent, WidgetRuntime, WidgetTag,
    WorkflowDefId,
};

use crate::sync_verify::{discover_slices, extract_roc_js_component_tags};
use crate::templates;
use crate::workflow_persona;

/// Domain and I/O errors surfaced by `portico`.
#[derive(Debug)]
pub enum CliError {
    /// Invalid CLI flag, missing argument, or invalid domain identifier.
    Usage(String),
    /// Filesystem read/write failure.
    Io {
        /// Path involved in the I/O operation.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Manifest or Cedar policy parsing error.
    Parse(String),
    /// Architectural fitness gate (`portico verify`) failed with one or more violations.
    VerifyFailed(String),
}

impl CliError {
    /// Wraps an `std::io::Error` with its target path.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::Io { path, source } => {
                write!(f, "I/O error at '{}': {source}", path.display())
            }
            Self::Parse(msg) => write!(f, "parse error: {msg}"),
            Self::VerifyFailed(report) => f.write_str(report),
        }
    }
}

impl std::error::Error for CliError {}

/// UI styling strategy selected for generated shells and widgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiFramework {
    /// Option A: `Portico` tokens + Tailwind v4 + Web Awesome 3 (zero `DaisyUI`).
    Wa,
    /// Option B: `Portico` tokens + Tailwind v4 + `DaisyUI` v5 + 5 cherry-picked WA primitives.
    Daisy,
}

impl UiFramework {
    /// Canonical CLI/wire identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wa => "wa",
            Self::Daisy => "daisy",
        }
    }
}

impl FromStr for UiFramework {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "wa" | "webawesome" => Ok(Self::Wa),
            "daisy" | "daisyui" => Ok(Self::Daisy),
            other => Err(CliError::Usage(format!(
                "invalid --ui '{other}': expected 'wa' or 'daisy'"
            ))),
        }
    }
}

/// Top-level scaffold kind supported by `portico new <name> --kind <kind>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectKind {
    /// Standalone typed CLI tool.
    Cli,
    /// Standalone backend microservice with Cedar OBO + mTLS + K8s manifests.
    Service,
    /// Axum + Native Roc SSR BFF + `roc-forge` islands + CSS HMR.
    Bff,
    /// Full Topology 2.5 `Portico` Portal Shell + Import Map + Search + Cedar OBO + Audit.
    Portal,
    /// Standalone UI widget/portlet repo + local `Portico` Dev Harness.
    Widget,
    /// Standalone complete vertical slice repo (`Domain.roc`, service, UI, Cedar, migrations).
    Slice,
}

impl ProjectKind {
    /// Canonical CLI identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Service => "service",
            Self::Bff => "bff",
            Self::Portal => "portal",
            Self::Widget => "widget",
            Self::Slice => "slice",
        }
    }
}

impl FromStr for ProjectKind {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cli" => Ok(Self::Cli),
            "service" => Ok(Self::Service),
            "bff" => Ok(Self::Bff),
            "portal" => Ok(Self::Portal),
            "widget" => Ok(Self::Widget),
            "slice" => Ok(Self::Slice),
            other => Err(CliError::Usage(format!(
                "invalid --kind '{other}': expected one of cli|service|bff|portal|widget|slice"
            ))),
        }
    }
}

/// Canonical `Portico` side-navigation group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavGroup {
    /// Data catalog, discovery, and exploration screens.
    Discover,
    /// Access reviews, policies, compliance, and governance screens.
    Govern,
    /// Operations, pipelines, jobs, and observability screens.
    Operate,
}

impl NavGroup {
    /// Display group name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discover => "Discover",
            Self::Govern => "Govern",
            Self::Operate => "Operate",
        }
    }

    /// Lowercase URL prefix segment.
    pub fn route_prefix(self) -> &'static str {
        match self {
            Self::Discover => "discover",
            Self::Govern => "govern",
            Self::Operate => "operate",
        }
    }

    /// Canonical sort order in the Portal side nav.
    pub fn group_order(self) -> u32 {
        match self {
            Self::Discover => 10,
            Self::Govern => 20,
            Self::Operate => 30,
        }
    }

    /// Default icon identifier.
    pub fn default_icon(self) -> &'static str {
        match self {
            Self::Discover => "compass",
            Self::Govern => "shield",
            Self::Operate => "activity",
        }
    }
}

impl FromStr for NavGroup {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Discover" | "discover" => Ok(Self::Discover),
            "Govern" | "govern" => Ok(Self::Govern),
            "Operate" | "operate" => Ok(Self::Operate),
            other => Err(CliError::Usage(format!(
                "invalid --nav-group '{other}': expected Discover|Govern|Operate"
            ))),
        }
    }
}

/// Optional rich imperative mount slot inside a pure Roc Web Component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MountKind {
    /// Pure VDOM widget with no imperative third-party mount.
    None,
    /// AG Grid Community mount slot.
    AgGrid,
    /// `CodeMirror` 6 SQL/code editor mount slot.
    CodeMirror,
    /// HTML5 `<canvas>` visualization mount slot.
    Canvas,
}

impl MountKind {
    /// Canonical CLI identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AgGrid => "ag-grid",
            Self::CodeMirror => "codemirror",
            Self::Canvas => "canvas",
        }
    }
}

impl FromStr for MountKind {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "ag-grid" => Ok(Self::AgGrid),
            "codemirror" => Ok(Self::CodeMirror),
            "canvas" => Ok(Self::Canvas),
            other => Err(CliError::Usage(format!(
                "invalid --mount '{other}': expected none|ag-grid|codemirror|canvas"
            ))),
        }
    }
}

/// Binary Apache Arrow IPC pushdown mode for data-plane widgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArrowMode {
    /// Server-paged tabular slices (`Action::QueryPaged`).
    Paged,
    /// Server-side aggregation for charts (`Action::QueryAggregate`).
    Aggregate,
    /// Single-row / KPI summary metrics (`Action::QuerySummary`).
    Summary,
    /// Live CDC streaming feed (`Action::QueryStream`).
    Stream,
}

impl ArrowMode {
    /// Canonical CLI / query-parameter label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paged => "paged",
            Self::Aggregate => "aggregate",
            Self::Summary => "summary",
            Self::Stream => "stream",
        }
    }

    /// Required Cedar action name for this Arrow mode.
    pub fn cedar_action(self) -> &'static str {
        match self {
            Self::Paged => "Action::QueryPaged",
            Self::Aggregate => "Action::QueryAggregate",
            Self::Summary => "Action::QuerySummary",
            Self::Stream => "Action::QueryStream",
        }
    }
}

impl FromStr for ArrowMode {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "paged" => Ok(Self::Paged),
            "aggregate" => Ok(Self::Aggregate),
            "summary" => Ok(Self::Summary),
            "stream" => Ok(Self::Stream),
            other => Err(CliError::Usage(format!(
                "invalid --arrow-mode '{other}': expected paged|aggregate|summary|stream"
            ))),
        }
    }
}

/// Control-Plane Bus / capability message taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapabilityKind {
    /// Imperative effectful command (`PorticoCmd`).
    Cmd,
    /// Interrogative read query (`PorticoQuery`).
    Query,
    /// Deterministic pure calculation (no bus / no side effects).
    PureCalc,
    /// Immutable past-tense domain event (`PorticoEvent`).
    Event,
}

impl CapabilityKind {
    /// Canonical CLI label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cmd => "cmd",
            Self::Query => "query",
            Self::PureCalc => "pure-calc",
            Self::Event => "event",
        }
    }

    /// Control-plane topic prefix, or `None` for pure calculations.
    pub fn bus_prefix(self) -> Option<&'static str> {
        match self {
            Self::Cmd => Some("portico.cmd.v1"),
            Self::Query => Some("portico.query.v1"),
            Self::PureCalc => None,
            Self::Event => Some("portico.event.v1"),
        }
    }
}

impl FromStr for CapabilityKind {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cmd" => Ok(Self::Cmd),
            "query" => Ok(Self::Query),
            "pure-calc" => Ok(Self::PureCalc),
            "event" => Ok(Self::Event),
            other => Err(CliError::Usage(format!(
                "invalid --kind '{other}': expected cmd|query|pure-calc|event"
            ))),
        }
    }
}

/// RPC protocol for `portico g rpc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcProtocol {
    /// `ConnectRPC` (HTTP/1.1 & HTTP/2, JSON or Protobuf).
    Connect,
    /// Native gRPC (`tonic` HTTP/2 + Protobuf).
    Grpc,
}

impl RpcProtocol {
    /// Canonical CLI label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Grpc => "grpc",
        }
    }
}

impl FromStr for RpcProtocol {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "connect" | "connectrpc" => Ok(Self::Connect),
            "grpc" => Ok(Self::Grpc),
            other => Err(CliError::Usage(format!(
                "invalid --protocol '{other}': expected connect|grpc"
            ))),
        }
    }
}

/// Direction for `portico g kafka`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KafkaDirection {
    /// Slice produces an event onto `portico.<slice>.<event>.v1`.
    Produce,
    /// Slice consumes an event with DLQ `portico.dlq.<slice>`.
    Consume,
}

/// Idempotency backend for Kafka consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdempotencyStore {
    /// Deduplicate message IDs inside `slice_<id>.processed_events`.
    Postgres,
    /// Deduplicate message IDs inside `portico:s:<id>:idem:*`.
    Valkey,
}

impl IdempotencyStore {
    /// Wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Valkey => "valkey",
        }
    }
}

impl FromStr for IdempotencyStore {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "postgres" => Ok(Self::Postgres),
            "valkey" => Ok(Self::Valkey),
            other => Err(CliError::Usage(format!(
                "invalid --idempotency '{other}': expected postgres|valkey"
            ))),
        }
    }
}

/// Deployment packaging target for `portico g deploy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeployTarget {
    /// Plain Kubernetes manifests.
    K8s,
    /// Kustomize base + overlays.
    Kustomize,
    /// Helm chart skeleton.
    Helm,
}

impl DeployTarget {
    /// Canonical CLI label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::K8s => "k8s",
            Self::Kustomize => "kustomize",
            Self::Helm => "helm",
        }
    }
}

impl FromStr for DeployTarget {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "k8s" => Ok(Self::K8s),
            "kustomize" => Ok(Self::Kustomize),
            "helm" => Ok(Self::Helm),
            other => Err(CliError::Usage(format!(
                "invalid --target '{other}': expected k8s|kustomize|helm"
            ))),
        }
    }
}

/// Workflow DAG pattern for `portico g workflow <name> --pattern=<pattern>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkflowPattern {
    /// Start form -> `NotInitiator` `SoD` Approval with SLA -> Attestation -> Outbox `ServiceTask` -> Terminal.
    Approval,
    /// Start form -> 2-way `ParallelFork(WaitAll)` (`steward_review` || `governor_review`) -> Final Approval -> Terminal.
    Parallel,
    /// Start form -> `HumanTask` (2h escalation to `data_owner`, 24h `AutoReject`) -> `ExclusiveBranch` (`triage.route_to == "sme"`).
    Escalation,
}

impl WorkflowPattern {
    /// Canonical CLI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Parallel => "parallel",
            Self::Escalation => "escalation",
        }
    }
}

impl FromStr for WorkflowPattern {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "approval" => Ok(Self::Approval),
            "parallel" => Ok(Self::Parallel),
            "escalation" => Ok(Self::Escalation),
            other => Err(CliError::Usage(format!(
                "invalid --pattern '{other}': expected approval|parallel|escalation"
            ))),
        }
    }
}

/// Organizational scope template selector for `portico g persona <role> --scope=<kind>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonaScopeKind {
    /// Enterprise-wide scope.
    Enterprise,
    /// Single business/data domain scope.
    Domain,
    /// Specific sub-domain scope within a parent domain.
    SubDomain,
    /// Data product engineering portfolio scope.
    Portfolio,
}

impl FromStr for PersonaScopeKind {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "enterprise" => Ok(Self::Enterprise),
            "domain" => Ok(Self::Domain),
            "subdomain" | "sub_domain" | "sub-domain" => Ok(Self::SubDomain),
            "portfolio" | "product_portfolio" | "product-portfolio" => Ok(Self::Portfolio),
            other => Err(CliError::Usage(format!(
                "invalid --scope '{other}': expected enterprise|domain|subdomain|portfolio"
            ))),
        }
    }
}

/// Slice hosting topology for `portico g slice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SliceTopology {
    /// Mounted in-process inside the Portal BFF.
    InProcess,
    /// Deployed as an independent service behind BFF mTLS proxy.
    Standalone,
}

/// Infrastructure resource selection (`--resources postgres,valkey,kafka,qdrant`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceSet {
    /// Dedicated `slice_<id>` `PostgreSQL` 17 schema.
    pub postgres: bool,
    /// Dedicated `portico:s:<id>:*` Valkey 8 keyspace.
    pub valkey: bool,
    /// Kafka / Redpanda topics (`portico.<id>.*` / `portico.dlq.<id>`).
    pub kafka: bool,
    /// Qdrant hybrid search registration.
    pub qdrant: bool,
}

impl ResourceSet {
    /// Parses a comma-separated list of resource identifiers.
    pub fn parse_csv(raw: &str) -> Result<Self, CliError> {
        let mut set = Self::default();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match item {
                "postgres" | "pg" => set.postgres = true,
                "valkey" | "redis" => set.valkey = true,
                "kafka" | "redpanda" => set.kafka = true,
                "qdrant" => set.qdrant = true,
                "none" => {}
                other => {
                    return Err(CliError::Usage(format!(
                        "unknown resource '{other}': expected comma-separated postgres,valkey,kafka,qdrant"
                    )));
                }
            }
        }
        Ok(set)
    }

    /// Returns true if no infrastructure resource is enabled.
    pub fn is_empty(self) -> bool {
        !(self.postgres || self.valkey || self.kafka || self.qdrant)
    }

    /// Merges two resource sets (union).
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        Self {
            postgres: self.postgres || other.postgres,
            valkey: self.valkey || other.valkey,
            kafka: self.kafka || other.kafka,
            qdrant: self.qdrant || other.qdrant,
        }
    }
}

/// Deployment add-ons (`--deploy k8s,mtls,strimzi,otel,keda`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeploySet {
    /// Base Kubernetes Deployment + Service + `NetworkPolicy`.
    pub k8s: bool,
    /// Istio/SPIFFE STRICT mTLS `PeerAuthentication` + `AuthorizationPolicy`.
    pub mtls: bool,
    /// Strimzi `KafkaTopic` + `KafkaUser` CRDs.
    pub strimzi: bool,
    /// OpenTelemetry `ServiceMonitor` & OTLP telemetry configuration.
    pub otel: bool,
    /// KEDA `ScaledObject` event-driven autoscaler.
    pub keda: bool,
}

impl DeploySet {
    /// Parses a comma-separated list of deployment feature flags.
    pub fn parse_csv(raw: &str) -> Result<Self, CliError> {
        let mut set = Self::default();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match item {
                "k8s" => set.k8s = true,
                "mtls" => set.mtls = true,
                "strimzi" => set.strimzi = true,
                "otel" => set.otel = true,
                "keda" => set.keda = true,
                "none" => {}
                other => {
                    return Err(CliError::Usage(format!(
                        "unknown --deploy feature '{other}': expected comma-separated k8s,mtls,strimzi,otel,keda"
                    )));
                }
            }
        }
        Ok(set)
    }

    /// Returns true if any deployment artifact was requested.
    pub fn any(self) -> bool {
        self.k8s || self.mtls || self.strimzi || self.otel || self.keda
    }
}

/// Shared file-writing flags (`--dry-run`, `--force`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExecutionOpts {
    /// Preview planned files without writing to disk.
    pub dry_run: bool,
    /// Overwrite existing files on disk.
    pub force: bool,
}

/// Validated specification for `portico new <name> --kind ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSpec {
    /// Original user-provided project name (e.g. `access-requests`).
    pub raw_name: String,
    /// Canonical validated `SliceId` (e.g. `access_requests`).
    pub slice_id: SliceId,
    /// Scaffold kind (`cli`, `service`, `bff`, `portal`, `widget`, `slice`).
    pub kind: ProjectKind,
    /// Implementation language (`roc` or `rust`).
    pub lang: SliceImpl,
    /// UI framework (`wa` or `daisy`).
    pub ui: UiFramework,
    /// Widget hosting runtime (used for `--kind widget` and slice widgets).
    pub runtime: WidgetRuntime,
    /// BFF upstream transport protocol.
    pub transport: ServiceTransport,
    /// Requested backing infrastructure resources.
    pub resources: ResourceSet,
    /// Cedar authorization roles permitted by default.
    pub roles: Vec<RoleName>,
    /// Enable AI Agent On-Behalf-Of (OBO) policy rules and human-approval gates.
    pub agent_obo: bool,
    /// Opt-in `<portico-slot>` maximize/zoom support (`display-mode`).
    pub zoomable: bool,
    /// Deployment manifest add-ons.
    pub deploy: DeploySet,
    /// Output directory root.
    pub out_dir: PathBuf,
    /// Execution flags.
    pub exec: ExecutionOpts,
}

/// Specification for `portico g slice <name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenSliceSpec {
    /// Validated vertical slice identifier.
    pub slice_id: SliceId,
    /// Hosting topology (`in-process` or `standalone`).
    pub topology: SliceTopology,
    /// Backend language (`roc`, `rust`, `python`, or `node`).
    pub lang: SliceImpl,
    /// UI styling strategy.
    pub ui: UiFramework,
    /// Widget hosting runtime (`roc-wc`, `scoped-wc`, `iframe`, or `render-slot`).
    pub runtime: WidgetRuntime,
    /// BFF upstream transport.
    pub transport: ServiceTransport,
    /// Infrastructure resources.
    pub resources: ResourceSet,
    /// Screen layout mutability policy.
    pub screen: CompositionPolicy,
    /// Portal side-navigation group.
    pub nav_group: NavGroup,
    /// Authorized Cedar roles.
    pub roles: Vec<RoleName>,
    /// Enable AI Agent OBO rules.
    pub agent_obo: bool,
    /// Opt-in zoom support.
    pub zoomable: bool,
}

/// Specification for `portico g widget <tag>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenWidgetSpec {
    /// Validated HTML custom element tag (e.g. `portico-kpi-pulse`).
    pub tag: WidgetTag,
    /// Optional owning vertical slice identifier (`None` auto-discovers from workspace).
    pub slice: Option<SliceId>,
    /// Topology 2.5 runtime tier (`roc-wc`, `scoped-wc`, `iframe`, `render-slot`).
    pub runtime: WidgetRuntime,
    /// Imperative mount slot integration.
    pub mount: MountKind,
    /// Optional binary Arrow IPC query mode.
    pub arrow_mode: Option<ArrowMode>,
    /// Opt-in zoom support (`display-mode`).
    pub zoomable: bool,
}

/// Separated file plan for `portico g widget`, distinguishing fresh widget scaffold files
/// (which respect `--force`) from non-destructively merged workspace registration files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidgetGeneratePlan {
    /// Newly generated widget source and descriptor files.
    pub scaffold_files: Vec<PlannedFile>,
    /// Existing workspace `portico-slice.json` / `roc-forge.toml` files merged with the new widget.
    pub merged_files: Vec<PlannedFile>,
}

/// Specification for `portico g capability <Action>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenCapabilitySpec {
    /// Validated Cedar action identifier.
    pub action: ActionName,
    /// Owning vertical slice identifier.
    pub slice: SliceId,
    /// Control-Plane Bus / pure calculation kind.
    pub kind: CapabilityKind,
    /// Permitted Cedar roles.
    pub roles: Vec<RoleName>,
    /// Emit AI Agent OBO delegation rules.
    pub agent_obo: bool,
    /// Require explicit human approval in Cedar `context` for AI agents.
    pub require_human_approval: bool,
}

/// Specification for `portico g rpc <Name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenRpcSpec {
    /// Validated `PascalCase` RPC service name.
    pub name: String,
    /// Owning vertical slice identifier.
    pub slice: SliceId,
    /// RPC wire protocol (`connect` or `grpc`).
    pub protocol: RpcProtocol,
}

/// Specification for `portico g migration <name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenMigrationSpec {
    /// Validated `snake_case` migration slug.
    pub name: String,
    /// Owning vertical slice identifier.
    pub slice: SliceId,
}

/// Specification for `portico g kafka <Event>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenKafkaSpec {
    /// Validated event name (e.g. `AccessApproved`).
    pub event: String,
    /// Owning vertical slice identifier.
    pub slice: SliceId,
    /// Produce vs consume topology.
    pub direction: KafkaDirection,
    /// Use transactional outbox delivery (`delivery = "outbox"`).
    pub outbox: bool,
    /// Consumer idempotency store (`postgres` or `valkey`).
    pub idempotency: IdempotencyStore,
}

/// Specification for `portico g search <Entity>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenSearchSpec {
    /// Indexed entity identifier (e.g. `Dataset` or `access_request`).
    pub entity: String,
    /// Owning vertical slice identifier.
    pub slice: SliceId,
    /// Facet field names.
    pub facets: Vec<String>,
    /// Full-page deep link route pattern.
    pub deep_link: RoutePattern,
    /// Quick-Peek slide-over drawer support.
    pub drawer: bool,
}

/// Specification for `portico g role <RoleName>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenRoleSpec {
    /// Validated Cedar role name.
    pub role: RoleName,
    /// Mapped `[data-role]` visual accent.
    pub visual_accent: VisualAccent,
    /// Optional parent role for Cedar role inheritance.
    pub inherits: Option<RoleName>,
}

/// Specification for `portico g workflow <name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenWorkflowSpec {
    /// Validated `snake_case` workflow definition identifier.
    pub def_id: WorkflowDefId,
    /// Selected workflow DAG pattern.
    pub pattern: WorkflowPattern,
    /// Optional owning vertical slice (`None` defaults to first discovered slice or `"governance"`).
    pub slice: Option<SliceId>,
}

/// Specification for `portico g persona <role>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenPersonaSpec {
    /// Validated persona identifier.
    pub persona_id: PersonaId,
    /// Validated Cedar role name matching `persona_id`.
    pub role: RoleName,
    /// Organizational [`DomainScope`] bound to this persona template.
    pub scope: DomainScope,
}

/// Specification for `portico g deploy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenDeploySpec {
    /// Packaging target (`k8s`, `kustomize`, or `helm`).
    pub target: DeployTarget,
    /// Generate mTLS STRICT `PeerAuthentication` + `AuthorizationPolicy`.
    pub mtls: bool,
    /// Generate OpenTelemetry `ServiceMonitor` / collector config.
    pub otel: bool,
    /// Generate KEDA `ScaledObject`.
    pub keda: bool,
    /// Generate Strimzi `KafkaTopic` / `KafkaUser` CRDs.
    pub strimzi: bool,
}

/// Discriminated union of all 13 `portico generate` (`portico g`) sub-generators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenTarget {
    /// `portico g slice <name>`
    Slice(GenSliceSpec),
    /// `portico g widget <tag>`
    Widget(GenWidgetSpec),
    /// `portico g capability <Action>`
    Capability(GenCapabilitySpec),
    /// `portico g rpc <Name>`
    Rpc(GenRpcSpec),
    /// `portico g migration <name>`
    Migration(GenMigrationSpec),
    /// `portico g kafka <Event>`
    Kafka(GenKafkaSpec),
    /// `portico g search <Entity>`
    Search(GenSearchSpec),
    /// `portico g role <RoleName>`
    Role(GenRoleSpec),
    /// `portico g workflow <name>`
    Workflow(GenWorkflowSpec),
    /// `portico g persona <role>`
    Persona(GenPersonaSpec),
    /// `portico g deploy`
    Deploy(GenDeploySpec),
}

/// Top-level parsed CLI command ADT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print CLI help usage text.
    Help,
    /// Print CLI version.
    Version,
    /// `portico new ...`
    New(NewSpec),
    /// `portico generate ...` / `portico g ...`
    Generate {
        /// Specific generator target and parsed options.
        target: GenTarget,
        /// Base workspace or slice directory.
        dir: PathBuf,
        /// Dry-run / force options.
        exec: ExecutionOpts,
    },
    /// `portico sync [dir]`
    Sync {
        /// Directory to scan for `portico-slice.json` manifests.
        dir: PathBuf,
        /// Preview without writing.
        dry_run: bool,
    },
    /// `portico verify [dir]`
    Verify {
        /// Directory to verify against `Portico` architectural fitness rules.
        dir: PathBuf,
    },
    /// `portico doctor [dir] [--live]`
    Doctor {
        /// Directory to verify and inspect for slice manifests.
        dir: PathBuf,
        /// Probe live slice `/healthz` and unsigned-call BFF HMAC rejection (`401`).
        live: bool,
    },
    /// `portico workflow replay-projections [--portal URL] [--principal SLUG] [--tenant ID]`
    WorkflowReplayProjections {
        /// Base portal HTTP URL (default `http://127.0.0.1:3040`).
        portal: String,
        /// Acting principal slug (default `carol`).
        principal: String,
        /// Optional tenant identifier.
        tenant: Option<String>,
        /// Optional bearer JWT token.
        token: Option<String>,
    },
}

/// Single pure planned file produced by a generator before any I/O occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFile {
    /// Relative path inside the target root directory.
    pub rel_path: PathBuf,
    /// Exact UTF-8 file contents to write.
    pub content: String,
    /// Short human-readable description shown in the CLI summary.
    pub description: String,
}

impl PlannedFile {
    /// Constructs a new `PlannedFile`.
    pub fn new(
        rel_path: impl Into<PathBuf>,
        content: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            rel_path: rel_path.into(),
            content: content.into(),
            description: description.into(),
        }
    }
}

/// Outcome of applying a single `PlannedFile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    /// File was created on disk.
    Created,
    /// Existing file was overwritten (`--force` or sync regeneration).
    Overwritten,
    /// Existing file was preserved because `--force` was not passed.
    SkippedExisting,
    /// Dry-run preview: file would be created.
    WouldCreate,
    /// Dry-run preview: file would overwrite an existing file.
    WouldOverwrite,
}

impl FileStatus {
    /// Short status badge for terminal output.
    pub fn badge(self) -> &'static str {
        match self {
            Self::Created => "create",
            Self::Overwritten => "overwrite",
            Self::SkippedExisting => "skip",
            Self::WouldCreate => "dry-run create",
            Self::WouldOverwrite => "dry-run overwrite",
        }
    }
}

/// Result entry for one planned file inside `PlanSummary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    /// Relative path inside the output root.
    pub rel_path: PathBuf,
    /// Outcome status.
    pub status: FileStatus,
    /// Content size in bytes.
    pub bytes: usize,
    /// Human-readable file purpose.
    pub description: String,
}

/// Structured summary returned by `apply_plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSummary {
    /// Root output directory.
    pub root: PathBuf,
    /// Whether this run was a dry-run preview.
    pub dry_run: bool,
    /// Ordered entries for each planned file.
    pub entries: Vec<PlanEntry>,
}

impl fmt::Display for PlanSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = if self.dry_run { "DRY-RUN" } else { "APPLIED" };
        writeln!(
            f,
            "portico [{mode}] root={} ({} file(s))",
            self.root.display(),
            self.entries.len()
        )?;
        for entry in &self.entries {
            writeln!(
                f,
                "  [{:>17}] {} ({} B) — {}",
                entry.status.badge(),
                entry.rel_path.display(),
                entry.bytes,
                entry.description
            )?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Naming & parsing helpers (pure)
// ---------------------------------------------------------------------------

/// Normalizes a user-supplied slice/project name (kebab-case or `snake_case`) into a valid `SliceId`.
pub fn normalize_slice_id(raw: &str) -> Result<SliceId, CliError> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    SliceId::parse(&normalized).map_err(|e| CliError::Usage(format!("invalid slice name '{raw}': {e}")))
}

/// Validates a user-supplied workflow slug (converting `-` to `_`) into a `snake_case` [`WorkflowDefId`].
pub fn normalize_workflow_def_id(raw: &str) -> Result<WorkflowDefId, CliError> {
    let normalized = raw.trim().replace('-', "_");
    WorkflowDefId::parse(&normalized)
        .map_err(|e| CliError::Usage(format!("invalid workflow name '{raw}': {e}")))
}

/// Validates a user-supplied persona/role slug (converting `-` to `_`) into both [`PersonaId`] and [`RoleName`].
pub fn normalize_persona_role(raw: &str) -> Result<(PersonaId, RoleName), CliError> {
    let normalized = raw.trim().replace('-', "_");
    let persona_id = PersonaId::parse(&normalized)
        .map_err(|e| CliError::Usage(format!("invalid persona role '{raw}': {e}")))?;
    let role = RoleName::parse(persona_id.as_str())
        .map_err(|e| CliError::Usage(format!("invalid role name '{raw}': {e}")))?;
    Ok((persona_id, role))
}

/// Converts any identifier to lowercase `kebab-case`.
pub fn to_kebab_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for (idx, ch) in raw.chars().enumerate() {
        if ch == '_' || ch == '-' || ch == ' ' || ch == ':' || ch == '.' {
            if !out.is_empty() && !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else if ch.is_ascii_uppercase() {
            if idx > 0 && !prev_dash && !out.is_empty() {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_owned()
}

/// Converts any identifier to lowercase `snake_case`.
pub fn to_snake_case(raw: &str) -> String {
    to_kebab_case(raw).replace('-', "_")
}

/// Converts any snake/kebab/camel identifier into `PascalCase`.
pub fn to_pascal_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut cap_next = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap_next {
                out.push(ch.to_ascii_uppercase());
                cap_next = false;
            } else {
                out.push(ch);
            }
        } else {
            cap_next = true;
        }
    }
    if out.is_empty() {
        "Item".to_owned()
    } else {
        out
    }
}

/// Derives the canonical default custom element tag (`portico-<kebab>-card`) for a slice.
pub fn default_widget_tag(slice_id: &SliceId) -> WidgetTag {
    let raw = format!("portico-{}-card", to_kebab_case(slice_id.as_str()));
    WidgetTag::parse(&raw).expect("derived portico-<kebab>-card tag is always valid")
}

/// Parses a comma-separated list of Cedar role names.
pub fn parse_roles_csv(raw: &str) -> Result<Vec<RoleName>, CliError> {
    let roles: Result<Vec<RoleName>, _> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let norm = s.to_ascii_lowercase().replace('-', "_");
            RoleName::parse(&norm).map_err(|e| CliError::Usage(format!("invalid role '{s}': {e}")))
        })
        .collect();
    let roles = roles?;
    if roles.is_empty() {
        return Err(CliError::Usage(
            "--roles requires at least one valid role name".to_owned(),
        ));
    }
    Ok(roles)
}

/// Returns the default `Portico` role list when `--roles` is omitted.
pub fn default_roles() -> Vec<RoleName> {
    ["data_owner", "data_consumer"]
        .into_iter()
        .map(|r| RoleName::parse(r).expect("built-in Portico role is valid"))
        .collect()
}

// ---------------------------------------------------------------------------
// Pure Planners
// ---------------------------------------------------------------------------

/// Pure planner for `portico new <name> --kind <kind>`.
pub fn plan_new(spec: &NewSpec) -> Vec<PlannedFile> {
    match spec.kind {
        ProjectKind::Slice => plan_standalone_slice(spec),
        ProjectKind::Portal => plan_portal(spec),
        ProjectKind::Bff => plan_bff(spec),
        ProjectKind::Service => plan_service(spec),
        ProjectKind::Widget => plan_widget_project(spec),
        ProjectKind::Cli => plan_cli_project(spec),
    }
}

fn plan_standalone_slice(spec: &NewSpec) -> Vec<PlannedFile> {
    let widget_tag = default_widget_tag(&spec.slice_id);
    let widget_module = to_pascal_case(widget_tag.as_str());
    let mut files = vec![PlannedFile::new(
        ".gitignore",
        templates::render_gitignore(),
        "Git ignore rules for compiler-generated target/ stubs and build outputs",
    )];
    if spec.runtime != WidgetRuntime::RenderSlot {
        files.insert(
            0,
            PlannedFile::new(
                "main.roc",
                templates::render_workspace_main_roc(),
                "Native Roc 0.1.0 workspace package manifest (web -> ./target/roc-forge/std/main.roc)",
            ),
        );
    }
    files.extend(plan_slice_files(
        "",
        &spec.slice_id,
        spec.lang,
        spec.ui,
        spec.runtime,
        spec.transport,
        spec.resources,
        CompositionPolicy::Fixed,
        NavGroup::Govern,
        &spec.roles,
        spec.agent_obo,
        spec.zoomable,
        &widget_tag,
        &widget_module,
        false,
    ));

    if !spec.resources.is_empty() {
        files.push(PlannedFile::new(
            "docker-compose.dev.yml",
            templates::render_docker_compose(&spec.raw_name, spec.resources),
            "Local dev stack (only requested resources)",
        ));
    }
    files.push(PlannedFile::new(
        "mise.toml",
        templates::render_mise_toml(&spec.raw_name, spec.ui, spec.lang, spec.resources),
        "Zero-Vite local dev tasks (mise)",
    ));
    files.push(PlannedFile::new(
        "Dockerfile",
        templates::render_dockerfile(&spec.raw_name, spec.lang),
        "Multi-stage container image",
    ));
    if spec.deploy.any() {
        files.extend(plan_deploy_files(
            "deploy",
            &spec.raw_name,
            &spec.slice_id,
            DeployTarget::K8s,
            spec.deploy,
            spec.resources,
        ));
    }
    files
}

fn plan_portal(spec: &NewSpec) -> Vec<PlannedFile> {
    let mut files = Vec::new();
    let sample_slice = SliceId::parse("catalog_overview").expect("valid constant slice id");
    let widget_tag = default_widget_tag(&sample_slice);
    let widget_module = to_pascal_case(widget_tag.as_str());

    files.push(PlannedFile::new(
        "main.roc",
        templates::render_workspace_main_roc(),
        "Native Roc 0.1.0 workspace package manifest (web -> ./target/roc-forge/std/main.roc)",
    ));
    files.push(PlannedFile::new(
        "roc-forge.toml",
        templates::render_portal_roc_js_toml(&widget_module, &widget_tag, spec.zoomable),
        "Portal-root roc-forge Web Component compiler config (out_dir = static/gen)",
    ));
    files.push(PlannedFile::new(
        ".gitignore",
        templates::render_gitignore(),
        "Git ignore rules for compiler-generated target/ stubs and build outputs",
    ));
    files.push(PlannedFile::new(
        "README.md",
        templates::render_portal_readme(&spec.raw_name, spec.ui, spec.resources),
        "Portico Portal Shell overview and dev workflow",
    ));
    files.push(PlannedFile::new(
        "portal-importmap.json",
        templates::render_importmap(&[]),
        "Topology 2.5 native browser Import Map",
    ));
    files.push(PlannedFile::new(
        "Cargo.toml",
        templates::render_portal_cargo_toml(&spec.raw_name),
        "Thin portico-web portal crate manifest",
    ));
    files.push(PlannedFile::new(
        "src/main.rs",
        templates::render_portal_main_rs(&spec.raw_name, spec.ui, spec.transport, spec.agent_obo),
        "Thin Axum portal entrypoint powered by portico_web::PortalBuilder",
    ));
    files.push(PlannedFile::new(
        "static/styles/brand.css",
        templates::render_portal_brand_css(&spec.raw_name),
        "Starter white-label & multi-tenant CSS token overrides",
    ));
    files.push(PlannedFile::new(
        "test-data/manifest.json",
        templates::render_portal_test_data_manifest(&spec.raw_name, &sample_slice),
        "Starter self-contained test-data fixture catalog",
    ));
    files.push(PlannedFile::new(
        workflow_persona::PERSONA_CATALOG_REL,
        workflow_persona::render_portal_starter_personas_json(),
        "Starter externalized persona experience catalog (data_owner)",
    ));
    files.push(PlannedFile::new(
        workflow_persona::WORKFLOWS_CATALOG_REL,
        workflow_persona::render_portal_starter_workflows_json(&sample_slice),
        "Starter parse-verified governance workflow definition catalog",
    ));
    files.push(PlannedFile::new(
        workflow_persona::WORKFLOW_STARTER_INSTANCE_REL,
        workflow_persona::render_portal_starter_workflow_instance_json(&sample_slice),
        "Starter externalized Data Owner workflow seed instance fixture",
    ));
    files.push(PlannedFile::new(
        "Dockerfile",
        templates::render_portal_dockerfile(&spec.raw_name),
        "Multi-stage production portal container image (non-root portico user + /healthz check)",
    ));
    files.push(PlannedFile::new(
        "policies/roles.json",
        templates::render_default_roles_json(),
        "Extensible Cedar role hierarchy & [data-role] visual accents",
    ));

    // Starter vertical slice inside `slices/catalog_overview/` with OBO MCP policies enabled
    // so Conversational AI Copilot (`POST /api/copilot/chat`), `portico verify`, and `portico sync` work immediately.
    files.extend(plan_slice_files(
        "slices/catalog_overview",
        &sample_slice,
        spec.lang,
        spec.ui,
        spec.runtime,
        ServiceTransport::InProcess,
        spec.resources,
        CompositionPolicy::Composable,
        NavGroup::Discover,
        &spec.roles,
        true,
        spec.zoomable,
        &widget_tag,
        &widget_module,
        true,
    ));

    if !spec.resources.is_empty() {
        files.push(PlannedFile::new(
            "docker-compose.dev.yml",
            templates::render_docker_compose(&spec.raw_name, spec.resources),
            "Portal local dev infrastructure",
        ));
    }
    files.push(PlannedFile::new(
        "mise.toml",
        templates::render_mise_toml(&spec.raw_name, spec.ui, spec.lang, spec.resources),
        "Zero-Vite portal dev tasks",
    ));
    if spec.deploy.any() {
        files.extend(plan_deploy_files(
            "deploy",
            &spec.raw_name,
            &spec.slice_id,
            DeployTarget::K8s,
            spec.deploy,
            spec.resources,
        ));
    }
    files
}

fn plan_bff(spec: &NewSpec) -> Vec<PlannedFile> {
    let mut files = vec![
        PlannedFile::new(
            "main.roc",
            templates::render_workspace_main_roc(),
            "Native Roc 0.1.0 workspace package manifest (web -> ./target/roc-forge/std/main.roc)",
        ),
        PlannedFile::new(
            ".gitignore",
            templates::render_gitignore(),
            "Git ignore rules for compiler-generated target/ stubs and build outputs",
        ),
        PlannedFile::new(
            "Cargo.toml",
            templates::render_bff_cargo_toml(&spec.raw_name),
            "Portico Axum + Roc SSR BFF crate manifest",
        ),
        PlannedFile::new(
            "src/main.rs",
            templates::render_bff_main_rs(&spec.raw_name, spec.ui, spec.transport, spec.agent_obo),
            "Axum BFF server with Cedar OBO, SSE HMR, and proxy routing",
        ),
        PlannedFile::new(
            "portal-importmap.json",
            templates::render_importmap(&[]),
            "Browser Import Map for roc-forge islands",
        ),
        PlannedFile::new(
            "mise.toml",
            templates::render_mise_toml(&spec.raw_name, spec.ui, SliceImpl::Rust, spec.resources),
            "BFF local dev tasks",
        ),
        PlannedFile::new(
            "Dockerfile",
            templates::render_dockerfile(&spec.raw_name, SliceImpl::Rust),
            "BFF container image",
        ),
    ];
    if !spec.resources.is_empty() {
        files.push(PlannedFile::new(
            "docker-compose.dev.yml",
            templates::render_docker_compose(&spec.raw_name, spec.resources),
            "Local dev stack",
        ));
    }
    if spec.deploy.any() {
        files.extend(plan_deploy_files(
            "deploy",
            &spec.raw_name,
            &spec.slice_id,
            DeployTarget::K8s,
            spec.deploy,
            spec.resources,
        ));
    }
    files
}

fn plan_service(spec: &NewSpec) -> Vec<PlannedFile> {
    let manifest = templates::build_slice_manifest(
        &spec.slice_id,
        spec.lang,
        spec.transport,
        spec.resources,
        CompositionPolicy::Fixed,
        NavGroup::Operate,
        spec.agent_obo,
        None,
    );
    let cedar_rel = format!("policies/{}.cedar", spec.slice_id.as_str());
    let mut files = vec![
        PlannedFile::new(
            "main.roc",
            templates::render_workspace_main_roc(),
            "Native Roc 0.1.0 workspace package manifest (web -> ./target/roc-forge/std/main.roc)",
        ),
        PlannedFile::new(
            ".gitignore",
            templates::render_gitignore(),
            "Git ignore rules for compiler-generated target/ stubs and build outputs",
        ),
        PlannedFile::new(
            "portico-slice.json",
            manifest.to_json_pretty(),
            "Backend capability manifest (validated via portico-core)",
        ),
        PlannedFile::new(
            cedar_rel,
            templates::render_cedar_policy(
                &spec.slice_id,
                &spec.roles,
                spec.agent_obo,
                &manifest.security.agent_policy.human_approval_actions,
            ),
            "Namespace-locked Cedar authorization policies",
        ),
        PlannedFile::new(
            "Domain.roc",
            templates::render_domain_roc(&spec.slice_id, spec.agent_obo),
            "Pure Roc 0.1.0 domain model & Wlaschin capabilities",
        ),
        PlannedFile::new(
            "Dockerfile",
            templates::render_dockerfile(&spec.raw_name, spec.lang),
            "Service container image",
        ),
        PlannedFile::new(
            "mise.toml",
            templates::render_mise_toml(&spec.raw_name, spec.ui, spec.lang, spec.resources),
            "Service dev tasks",
        ),
    ];

    match spec.lang {
        SliceImpl::Roc => {
            files.push(PlannedFile::new(
                "Service.roc",
                templates::render_service_roc(&spec.slice_id, spec.resources),
                "Pure Roc 0.1.0 backend service handlers",
            ));
        }
        SliceImpl::Rust => {
            files.push(PlannedFile::new(
                "Cargo.toml",
                templates::render_service_cargo_toml(&spec.raw_name),
                "Rust backend service manifest",
            ));
            files.push(PlannedFile::new(
                "src/service/mod.rs",
                templates::render_service_rust(&spec.slice_id, spec.transport, spec.resources),
                "Rust CapabilitySlice service with scoped infrastructure",
            ));
        }
        SliceImpl::Python => {
            files.push(PlannedFile::new(
                "service/portico_slice_auth.py",
                templates::render_python_slice_auth_sdk(),
                "Shared zero-dependency Python 3 BFF HMAC-SHA-256 & Cedar identity SDK",
            ));
            files.push(PlannedFile::new(
                "service/server.py",
                templates::render_python_render_slot_server(&spec.slice_id),
                "Zero-dependency Python 3 HTMX/Datastar HTML-fragment service",
            ));
        }
        SliceImpl::Node => {
            files.push(PlannedFile::new(
                "service/portico-slice-auth.ts",
                templates::render_ts_slice_auth_sdk(),
                "Shared zero-dependency TypeScript BFF HMAC-SHA-256 & Cedar identity SDK",
            ));
            files.push(PlannedFile::new(
                "service/server.ts",
                templates::render_node_ts_render_slot_server(&spec.slice_id),
                "Zero-dependency TypeScript Node.js HTMX/Datastar HTML-fragment service",
            ));
            files.push(PlannedFile::new(
                "service/server.test.ts",
                templates::render_node_ts_render_slot_test(&spec.slice_id),
                "Native node --test unit/integration suite for TypeScript render-slot",
            ));
        }
    }

    if spec.resources.postgres {
        files.push(PlannedFile::new(
            "migrations/0001_init.sql",
            templates::render_init_migration_sql(&spec.slice_id, spec.resources.kafka),
            "Slice-scoped PostgreSQL migration",
        ));
    }
    if spec.resources.kafka {
        files.push(PlannedFile::new(
            format!("schemas/{}_event.v1.proto", spec.slice_id.as_str()),
            templates::render_kafka_proto(&spec.slice_id, "Changed"),
            "Kafka domain event Protobuf schema",
        ));
    }
    if matches!(
        spec.transport,
        ServiceTransport::ConnectRpc | ServiceTransport::Grpc
    ) {
        let proto = if spec.transport == ServiceTransport::Grpc {
            RpcProtocol::Grpc
        } else {
            RpcProtocol::Connect
        };
        files.push(PlannedFile::new(
            format!("proto/{}.v1.proto", spec.slice_id.as_str()),
            templates::render_rpc_proto(&spec.slice_id, &to_pascal_case(spec.slice_id.as_str()), proto),
            "RPC service Protobuf contract",
        ));
    }
    if !spec.resources.is_empty() {
        files.push(PlannedFile::new(
            "docker-compose.dev.yml",
            templates::render_docker_compose(&spec.raw_name, spec.resources),
            "Local dev stack",
        ));
    }
    if spec.deploy.any() {
        files.extend(plan_deploy_files(
            "deploy",
            &spec.raw_name,
            &spec.slice_id,
            DeployTarget::K8s,
            spec.deploy,
            spec.resources,
        ));
    }
    files
}

fn plan_widget_project(spec: &NewSpec) -> Vec<PlannedFile> {
    let tag = WidgetTag::parse(to_kebab_case(&spec.raw_name))
        .unwrap_or_else(|_| default_widget_tag(&spec.slice_id));
    let module = to_pascal_case(tag.as_str());
    let manifest = templates::build_slice_manifest(
        &spec.slice_id,
        SliceImpl::Roc,
        ServiceTransport::InProcess,
        ResourceSet::default(),
        CompositionPolicy::Configurable,
        NavGroup::Discover,
        spec.agent_obo,
        Some((&tag, spec.runtime, spec.zoomable, &module)),
    );
    let cedar_rel = format!("policies/{}.cedar", spec.slice_id.as_str());
    vec![
        PlannedFile::new(
            "main.roc",
            templates::render_workspace_main_roc(),
            "Native Roc 0.1.0 workspace package manifest (web -> ./target/roc-forge/std/main.roc)",
        ),
        PlannedFile::new(
            ".gitignore",
            templates::render_gitignore(),
            "Git ignore rules for compiler-generated target/ stubs and build outputs",
        ),
        PlannedFile::new(
            "portico-slice.json",
            manifest.to_json_pretty(),
            "Widget capability manifest",
        ),
        PlannedFile::new(
            cedar_rel,
            templates::render_cedar_policy(
                &spec.slice_id,
                &spec.roles,
                spec.agent_obo,
                &manifest.security.agent_policy.human_approval_actions,
            ),
            "Widget Cedar mount policies",
        ),
        PlannedFile::new(
            "ui/PorticoBus.roc",
            templates::render_portico_bus_roc(),
            "Pure Roc 0.1.0 Portico Control-Plane Bus nominal types (PorticoCmd/PorticoQuery/PorticoEvent)",
        ),
        PlannedFile::new(
            format!("ui/{module}.roc"),
            templates::render_widget_roc(
                &module,
                &tag,
                &spec.slice_id,
                spec.ui,
                MountKind::None,
                None,
                spec.zoomable,
            ),
            "Pure Roc 0.1.0 Shadow DOM Web Component",
        ),
        PlannedFile::new(
            "ui/roc-forge.toml",
            templates::render_roc_js_toml(&module, &tag, spec.zoomable, MountKind::None),
            "roc-forge Web Component manifest (Shadow DOM + portico-base)",
        ),
        PlannedFile::new(
            "dev-harness.html",
            templates::render_widget_dev_harness_html(&tag, spec.ui, spec.zoomable),
            "Standalone Portico Dev Harness drawer",
        ),
        PlannedFile::new(
            "mise.toml",
            templates::render_mise_toml(&spec.raw_name, spec.ui, SliceImpl::Roc, ResourceSet::default()),
            "Widget local dev tasks",
        ),
    ]
}

fn plan_cli_project(spec: &NewSpec) -> Vec<PlannedFile> {
    let mut files = vec![
        PlannedFile::new(
            ".gitignore",
            templates::render_gitignore(),
            "Git ignore rules for compiler-generated target/ stubs and build outputs",
        ),
        PlannedFile::new(
            "mise.toml",
            templates::render_mise_toml(&spec.raw_name, spec.ui, spec.lang, spec.resources),
            "CLI local dev tasks",
        ),
    ];
    match spec.lang {
        SliceImpl::Roc => {
            files.push(PlannedFile::new(
                "main.roc",
                templates::render_workspace_main_roc(),
                "Native Roc 0.1.0 workspace package manifest (web -> ./target/roc-forge/std/main.roc)",
            ));
            files.push(PlannedFile::new(
                "Domain.roc",
                templates::render_domain_roc(&spec.slice_id, spec.agent_obo),
                "Pure Roc 0.1.0 domain logic + unit tests",
            ));
            files.push(PlannedFile::new(
                "Main.roc",
                templates::render_cli_main_roc(&spec.raw_name, &spec.slice_id),
                "Pure Roc 0.1.0 typed CLI entrypoint",
            ));
        }
        SliceImpl::Rust | SliceImpl::Python | SliceImpl::Node => {
            files.push(PlannedFile::new(
                "Cargo.toml",
                templates::render_cli_cargo_toml(&spec.raw_name),
                "Rust typed CLI crate manifest",
            ));
            files.push(PlannedFile::new(
                "src/main.rs",
                templates::render_cli_main_rs(&spec.raw_name),
                "Zero-dependency typed Rust CLI entrypoint",
            ));
        }
    }
    if !spec.resources.is_empty() {
        files.push(PlannedFile::new(
            "docker-compose.dev.yml",
            templates::render_docker_compose(&spec.raw_name, spec.resources),
            "Local dev stack",
        ));
    }
    files
}

/// Pure planner for all 9 `portico generate` (`portico g`) sub-generators.
///
/// `slice_dir_prefix` is `""` when generating directly inside an existing matching slice
/// directory, or `"slices/<slice>"` when generating from a portal/workspace root.
pub fn plan_generate(target: &GenTarget, slice_dir_prefix: &str) -> Vec<PlannedFile> {
    match target {
        GenTarget::Slice(s) => {
            let prefix = if slice_dir_prefix.is_empty() {
                format!("slices/{}", s.slice_id.as_str())
            } else {
                slice_dir_prefix.to_owned()
            };
            let widget_tag = default_widget_tag(&s.slice_id);
            let widget_module = to_pascal_case(widget_tag.as_str());
            let transport = match s.topology {
                SliceTopology::InProcess => ServiceTransport::InProcess,
                SliceTopology::Standalone => s.transport,
            };
            plan_slice_files(
                &prefix,
                &s.slice_id,
                s.lang,
                s.ui,
                s.runtime,
                transport,
                s.resources,
                s.screen,
                s.nav_group,
                &s.roles,
                s.agent_obo,
                s.zoomable,
                &widget_tag,
                &widget_module,
                false,
            )
        }
        GenTarget::Widget(w) => {
            let slice = w
                .slice
                .clone()
                .unwrap_or_else(|| SliceId::parse("widgets").expect("valid constant slice id"));
            plan_widget_scaffold_files(w, &slice, slice_dir_prefix)
        }
        GenTarget::Capability(c) => {
            let snake = to_snake_case(c.action.short_name());
            let pascal = to_pascal_case(c.action.short_name());
            vec![
                PlannedFile::new(
                    join_prefix(slice_dir_prefix, &format!("policies/{snake}.cedar")),
                    templates::render_capability_cedar(
                        &c.slice,
                        &c.action,
                        &c.roles,
                        c.agent_obo,
                        c.require_human_approval,
                    ),
                    "Capability Cedar authorization policy",
                ),
                PlannedFile::new(
                    join_prefix(slice_dir_prefix, &format!("capabilities/{pascal}Cap.roc")),
                    templates::render_capability_roc(c),
                    "Wlaschin private opaque capability module + expect tests",
                ),
            ]
        }
        GenTarget::Rpc(r) => {
            let snake = to_snake_case(&r.name);
            vec![
                PlannedFile::new(
                    join_prefix(slice_dir_prefix, &format!("proto/{snake}.v1.proto")),
                    templates::render_rpc_proto(&r.slice, &r.name, r.protocol),
                    "RPC Protobuf service definition",
                ),
                PlannedFile::new(
                    join_prefix(slice_dir_prefix, &format!("service/{snake}_rpc.rs")),
                    templates::render_rpc_handler_stub(r),
                    "Typed RPC handler stub with OBO assertion extraction",
                ),
            ]
        }
        GenTarget::Migration(m) => {
            let snake = to_snake_case(&m.name);
            vec![PlannedFile::new(
                join_prefix(slice_dir_prefix, &format!("migrations/0002_{snake}.sql")),
                templates::render_named_migration_sql(&m.slice, &snake),
                "Slice-scoped PostgreSQL migration",
            )]
        }
        GenTarget::Kafka(k) => {
            let snake = to_snake_case(&k.event);
            vec![
                PlannedFile::new(
                    join_prefix(slice_dir_prefix, &format!("schemas/{snake}.v1.proto")),
                    templates::render_kafka_proto(&k.slice, &k.event),
                    "Kafka event Protobuf schema",
                ),
                PlannedFile::new(
                    join_prefix(slice_dir_prefix, &format!("messaging/{snake}_kafka.rs")),
                    templates::render_kafka_handler(k),
                    "Scoped Kafka producer/consumer stub",
                ),
            ]
        }
        GenTarget::Search(s) => {
            let snake = to_snake_case(&s.entity);
            vec![PlannedFile::new(
                join_prefix(slice_dir_prefix, &format!("search/{snake}_search.json")),
                templates::render_search_spec_json(s),
                "Qdrant hybrid search & facet registration fragment",
            )]
        }
        GenTarget::Role(r) => {
            let (cedar, json) = templates::render_role_files(r);
            vec![
                PlannedFile::new(
                    format!("policies/roles/{}.json", r.role.as_str()),
                    json,
                    "Extensible Cedar role & visual accent definition",
                ),
                PlannedFile::new(
                    format!("policies/roles/{}.cedar", r.role.as_str()),
                    cedar,
                    "Starter Cedar policy template for role",
                ),
            ]
        }
        GenTarget::Workflow(w) => workflow_persona::plan_workflow_fresh(w),
        GenTarget::Persona(p) => workflow_persona::plan_persona_fresh(p),
        GenTarget::Deploy(d) => {
            let deploy_set = DeploySet {
                k8s: true,
                mtls: d.mtls,
                strimzi: d.strimzi,
                otel: d.otel,
                keda: d.keda,
            };
            let default_slice = SliceId::parse("portico_service").expect("valid constant slice id");
            plan_deploy_files(
                "deploy",
                "portico-service",
                &default_slice,
                d.target,
                deploy_set,
                ResourceSet {
                    postgres: true,
                    valkey: true,
                    kafka: d.strimzi,
                    qdrant: false,
                },
            )
        }
    }
}

/// Pure scaffold file builder for `portico g widget <tag>`.
fn plan_widget_scaffold_files(
    w: &GenWidgetSpec,
    slice: &SliceId,
    slice_dir_prefix: &str,
) -> Vec<PlannedFile> {
    let module = to_pascal_case(w.tag.as_str());
    let mut files = vec![
        PlannedFile::new(
            join_prefix(slice_dir_prefix, "ui/PorticoBus.roc"),
            templates::render_portico_bus_roc(),
            "Pure Roc 0.1.0 Portico Control-Plane Bus nominal types (PorticoCmd/PorticoQuery/PorticoEvent)",
        ),
        PlannedFile::new(
            join_prefix(slice_dir_prefix, &format!("ui/{module}.roc")),
            templates::render_widget_roc(
                &module,
                &w.tag,
                slice,
                UiFramework::Wa,
                w.mount,
                w.arrow_mode,
                w.zoomable,
            ),
            "Pure Roc 0.1.0 Elmish Shadow DOM Web Component + expect tests",
        ),
        PlannedFile::new(
            join_prefix(slice_dir_prefix, &format!("ui/{}.roc-forge.toml", w.tag.as_str())),
            templates::render_roc_js_toml(&module, &w.tag, w.zoomable, w.mount),
            "Widget roc-forge component descriptor",
        ),
    ];
    if w.runtime == WidgetRuntime::Iframe {
        files.push(PlannedFile::new(
            join_prefix(slice_dir_prefix, &format!("ui/{}-iframe.html", w.tag.as_str())),
            templates::render_iframe_widget_html(&w.tag, slice),
            "Tier-3 sandboxed iframe bridge host",
        ));
    }
    files
}

/// Workspace-aware planner for `portico g widget <tag>`.
///
/// Generates the pure-Roc widget files and non-destructively registers the widget in
/// `<slice>/portico-slice.json`, `<slice>/ui/roc-forge.toml` (when present), and portal-root
/// `roc-forge.toml` (when present) without mutating disk during planning.
pub fn plan_generate_widget(
    spec: &GenWidgetSpec,
    dir: &Path,
    force: bool,
) -> Result<WidgetGeneratePlan, CliError> {
    let slice = resolve_widget_slice(spec.slice.as_ref(), dir)?;
    let slice_prefix = resolve_widget_slice_prefix(dir, &slice);
    let portal_root_toml_rel = PathBuf::from("roc-forge.toml");
    let has_portal_root_toml = !slice_prefix.is_empty() && dir.join(&portal_root_toml_rel).is_file();

    let scaffold_files = plan_widget_scaffold_files(spec, &slice, &slice_prefix);
    let mut merged_files = Vec::new();

    // 1. Register widget in owning slice's `portico-slice.json` when present.
    let manifest_rel = join_prefix(&slice_prefix, "portico-slice.json");
    let manifest_path = dir.join(&manifest_rel);
    if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path).map_err(|e| CliError::io(&manifest_path, e))?;
        let updated =
            merge_widget_into_manifest(&raw, spec, &slice, has_portal_root_toml, force)?;
        merged_files.push(PlannedFile::new(
            manifest_rel,
            updated,
            format!(
                "Registered widget '{}' ({}) in portico-slice.json",
                spec.tag.as_str(),
                spec.runtime.as_str()
            ),
        ));
    }

    // 2. Register `[component.<tag>]` in portal-root and slice `roc-forge.toml` files when present.
    if matches!(spec.runtime, WidgetRuntime::RocWc | WidgetRuntime::ScopedWc) {
        let mut toml_rels = Vec::new();
        if has_portal_root_toml {
            toml_rels.push(portal_root_toml_rel);
        }
        for candidate in [
            join_prefix(&slice_prefix, "ui/roc-forge.toml"),
            join_prefix(&slice_prefix, "roc-forge.toml"),
        ] {
            if !toml_rels.contains(&candidate) && dir.join(&candidate).is_file() {
                toml_rels.push(candidate);
            }
        }

        for rel in toml_rels {
            let full_path = dir.join(&rel);
            let raw = fs::read_to_string(&full_path).map_err(|e| CliError::io(&full_path, e))?;
            let updated = merge_widget_into_roc_js_toml(&raw, spec, force)?;
            merged_files.push(PlannedFile::new(
                rel,
                updated,
                format!("Registered [component.{}] in roc-forge.toml", spec.tag.as_str()),
            ));
        }
    }

    Ok(WidgetGeneratePlan {
        scaffold_files,
        merged_files,
    })
}

fn resolve_widget_slice(explicit: Option<&SliceId>, dir: &Path) -> Result<SliceId, CliError> {
    if let Some(slice) = explicit {
        return Ok(slice.clone());
    }
    let root_manifest = dir.join("portico-slice.json");
    if let Ok(raw) = fs::read_to_string(&root_manifest)
        && let Ok(manifest) = CapabilityManifest::from_json(&raw)
    {
        return Ok(manifest.id);
    }
    if dir.is_dir()
        && let Ok(slices) = discover_slices(dir)
        && let Some(first) = slices.into_iter().next()
    {
        return Ok(first.manifest.id);
    }
    Err(CliError::Usage(
        "`portico g widget` requires --slice <name> (no portico-slice.json discovered in target directory)"
            .to_owned(),
    ))
}

fn resolve_widget_slice_prefix(dir: &Path, slice: &SliceId) -> String {
    let manifest_path = dir.join("portico-slice.json");
    if let Ok(raw) = fs::read_to_string(&manifest_path)
        && let Ok(manifest) = CapabilityManifest::from_json(&raw)
        && manifest.id == *slice
    {
        return String::new();
    }
    format!("slices/{}", slice.as_str())
}

/// Pure, parse-don't-validate merger inserting or updating a `WidgetSpec` inside
/// an existing `portico-slice.json` document.
pub fn merge_widget_into_manifest(
    existing_json: &str,
    spec: &GenWidgetSpec,
    slice: &SliceId,
    portal_static_gen: bool,
    force: bool,
) -> Result<String, CliError> {
    let mut manifest = CapabilityManifest::from_json(existing_json)
        .map_err(|e| CliError::Parse(format!("invalid portico-slice.json: {e}")))?;

    let new_widget = templates::build_widget_spec(
        &spec.tag,
        slice,
        spec.runtime,
        spec.zoomable,
        spec.arrow_mode,
        portal_static_gen,
    );

    if let Some(existing) = manifest
        .widgets
        .iter_mut()
        .find(|w| w.tag == new_widget.tag || w.id == new_widget.id)
    {
        if !force {
            return Err(CliError::Usage(format!(
                "widget '{}' is already registered in portico-slice.json; re-run with --force to replace it",
                spec.tag.as_str()
            )));
        }
        *existing = new_widget;
    } else {
        manifest.widgets.push(new_widget);
    }

    let violations = manifest.validate_manifest();
    if !violations.is_empty() {
        let joined = violations
            .into_iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CliError::Parse(format!(
            "merged portico-slice.json failed invariant check: {joined}"
        )));
    }

    Ok(manifest.to_json_pretty())
}

/// Pure, non-destructive merger adding or replacing `[component.<tag>]` (and any required
/// mount `[extern.*]` block) inside an existing `roc-forge.toml` document.
pub fn merge_widget_into_roc_js_toml(
    existing_toml: &str,
    spec: &GenWidgetSpec,
    force: bool,
) -> Result<String, CliError> {
    let tag = spec.tag.as_str();
    let module = to_pascal_case(tag);
    let existing_tags = extract_roc_js_component_tags(existing_toml);

    let mut base = if existing_tags.contains(tag) {
        if !force {
            return Err(CliError::Usage(format!(
                "[component.{tag}] is already declared in roc-forge.toml; re-run with --force to replace it"
            )));
        }
        strip_roc_js_component_section(existing_toml, tag)
    } else {
        existing_toml.to_owned()
    };

    if !base.is_empty() && !base.ends_with('\n') {
        base.push('\n');
    }

    let mount_extern = templates::render_roc_js_mount_extern(spec.mount);
    if !mount_extern.is_empty() {
        let extern_header = match spec.mount {
            MountKind::AgGrid => "[extern.AgGrid]",
            MountKind::CodeMirror => "[extern.CmView]",
            MountKind::None | MountKind::Canvas => "",
        };
        if !extern_header.is_empty() && !base.contains(extern_header) {
            base.push_str(mount_extern);
        }
    }

    if !base.is_empty() && !base.ends_with("\n\n") {
        base.push('\n');
    }
    base.push_str(&templates::render_roc_js_component_section(
        &module,
        &spec.tag,
        spec.zoomable,
    ));

    Ok(base)
}

fn strip_roc_js_component_section(toml_src: &str, target_tag: &str) -> String {
    let mut kept = Vec::new();
    let mut skipping = false;

    for line in toml_src.lines() {
        let trimmed = line.trim();
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let header = inner.trim();
            skipping = header
                .strip_prefix("component.")
                .map(|raw| raw.trim().trim_matches('"'))
                .is_some_and(|tag| tag == target_tag);
        }
        if !skipping {
            kept.push(line);
        }
    }

    let mut joined = kept.join("\n");
    while joined.ends_with('\n') {
        joined.pop();
    }
    if !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

#[allow(clippy::too_many_arguments)]
fn plan_slice_files(
    prefix: &str,
    slice_id: &SliceId,
    lang: SliceImpl,
    ui: UiFramework,
    runtime: WidgetRuntime,
    transport: ServiceTransport,
    resources: ResourceSet,
    screen: CompositionPolicy,
    nav_group: NavGroup,
    roles: &[RoleName],
    agent_obo: bool,
    zoomable: bool,
    widget_tag: &WidgetTag,
    widget_module: &str,
    portal_static_gen: bool,
) -> Vec<PlannedFile> {
    let mut manifest = templates::build_slice_manifest(
        slice_id,
        lang,
        transport,
        resources,
        screen,
        nav_group,
        agent_obo,
        Some((widget_tag, runtime, zoomable, widget_module)),
    );
    if portal_static_gen && runtime == WidgetRuntime::RocWc {
        for widget in &mut manifest.widgets {
            widget.entry = format!("/static/gen/{widget_module}.js");
        }
    }

    let mut files = vec![
        PlannedFile::new(
            join_prefix(prefix, "portico-slice.json"),
            manifest.to_json_pretty(),
            "Canonical vertical-slice capability manifest",
        ),
        PlannedFile::new(
            join_prefix(prefix, &format!("policies/{}.cedar", slice_id.as_str())),
            templates::render_cedar_policy(
                slice_id,
                roles,
                agent_obo,
                &manifest.security.agent_policy.human_approval_actions,
            ),
            "Namespace-locked Cedar authorization policies",
        ),
    ];

    if runtime != WidgetRuntime::RenderSlot {
        let views_module = format!("{}Views", to_pascal_case(slice_id.as_str()));
        files.extend([
            PlannedFile::new(
                join_prefix(prefix, "Domain.roc"),
                templates::render_domain_roc(slice_id, agent_obo),
                "Pure Roc 0.1.0 domain model, Wlaschin Cap :=, and expect tests",
            ),
            PlannedFile::new(
                join_prefix(prefix, &format!("ui/{views_module}.roc")),
                templates::render_views_roc(slice_id),
                "Pure Roc 0.1.0 Html DSL SSR & Datastar/HTMX morphing fragment views (--emit=rs)",
            ),
            PlannedFile::new(
                join_prefix(prefix, "ui/PorticoBus.roc"),
                templates::render_portico_bus_roc(),
                "Pure Roc 0.1.0 Portico Control-Plane Bus nominal types (PorticoCmd/PorticoQuery/PorticoEvent)",
            ),
            PlannedFile::new(
                join_prefix(prefix, &format!("ui/{widget_module}.roc")),
                templates::render_widget_roc(
                    widget_module,
                    widget_tag,
                    slice_id,
                    ui,
                    MountKind::None,
                    None,
                    zoomable,
                ),
                "Pure Roc 0.1.0 Shadow DOM Web Component + expect tests",
            ),
            PlannedFile::new(
                join_prefix(prefix, "ui/roc-forge.toml"),
                templates::render_roc_js_toml(widget_module, widget_tag, zoomable, MountKind::None),
                "roc-forge Web Component config (dom = shadow, portico-base)",
            ),
        ]);
    }

    match lang {
        SliceImpl::Roc => {
            files.push(PlannedFile::new(
                join_prefix(prefix, "Service.roc"),
                templates::render_service_roc(slice_id, resources),
                "Pure Roc 0.1.0 slice handlers (zero Rust required)",
            ));
        }
        SliceImpl::Rust => {
            files.push(PlannedFile::new(
                join_prefix(prefix, "service/mod.rs"),
                templates::render_service_rust(slice_id, transport, resources),
                "Rust CapabilitySlice service with scoped Postgres/Valkey/Kafka",
            ));
        }
        SliceImpl::Python => {
            files.push(PlannedFile::new(
                join_prefix(prefix, "service/portico_slice_auth.py"),
                templates::render_python_slice_auth_sdk(),
                "Shared zero-dependency Python 3 BFF HMAC-SHA-256 & Cedar identity SDK",
            ));
            files.push(PlannedFile::new(
                join_prefix(prefix, "service/server.py"),
                templates::render_python_render_slot_server(slice_id),
                "Zero-dependency Python 3 HTMX/Datastar HTML-fragment service",
            ));
        }
        SliceImpl::Node => {
            files.push(PlannedFile::new(
                join_prefix(prefix, "service/portico-slice-auth.ts"),
                templates::render_ts_slice_auth_sdk(),
                "Shared zero-dependency TypeScript BFF HMAC-SHA-256 & Cedar identity SDK",
            ));
            files.push(PlannedFile::new(
                join_prefix(prefix, "service/server.ts"),
                templates::render_node_ts_render_slot_server(slice_id),
                "Zero-dependency TypeScript Node.js HTMX/Datastar HTML-fragment service",
            ));
            files.push(PlannedFile::new(
                join_prefix(prefix, "service/server.test.ts"),
                templates::render_node_ts_render_slot_test(slice_id),
                "Native node --test unit/integration suite for TypeScript render-slot",
            ));
        }
    }

    if resources.postgres {
        files.push(PlannedFile::new(
            join_prefix(prefix, "migrations/0001_init.sql"),
            templates::render_init_migration_sql(slice_id, resources.kafka),
            "Slice-scoped PostgreSQL migration (slice_<id>)",
        ));
    }
    if resources.kafka {
        files.push(PlannedFile::new(
            join_prefix(prefix, &format!("schemas/{}_updated.v1.proto", slice_id.as_str())),
            templates::render_kafka_proto(slice_id, "Updated"),
            "Kafka domain event Protobuf schema",
        ));
    }
    if matches!(
        transport,
        ServiceTransport::ConnectRpc | ServiceTransport::Grpc
    ) {
        let protocol = if transport == ServiceTransport::Grpc {
            RpcProtocol::Grpc
        } else {
            RpcProtocol::Connect
        };
        files.push(PlannedFile::new(
            join_prefix(prefix, &format!("proto/{}.v1.proto", slice_id.as_str())),
            templates::render_rpc_proto(slice_id, &to_pascal_case(slice_id.as_str()), protocol),
            "ConnectRPC/gRPC service Protobuf contract",
        ));
    }

    files
}

fn plan_deploy_files(
    prefix: &str,
    name: &str,
    slice_id: &SliceId,
    target: DeployTarget,
    deploy: DeploySet,
    resources: ResourceSet,
) -> Vec<PlannedFile> {
    let mut files = vec![
        PlannedFile::new(
            join_prefix(prefix, "k8s/deployment.yaml"),
            templates::render_k8s_deployment(name, slice_id),
            "Kubernetes Deployment & ClusterIP Service",
        ),
        PlannedFile::new(
            join_prefix(prefix, "k8s/network-policy.yaml"),
            templates::render_k8s_network_policy(slice_id, resources),
            "Zero-trust slice NetworkPolicy",
        ),
    ];

    if deploy.mtls {
        files.push(PlannedFile::new(
            join_prefix(prefix, "k8s/mtls-policy.yaml"),
            templates::render_k8s_mtls_policy(name, slice_id),
            "STRICT mTLS PeerAuthentication & AuthorizationPolicy",
        ));
    }
    if deploy.strimzi {
        files.push(PlannedFile::new(
            join_prefix(prefix, "strimzi/kafka-resources.yaml"),
            templates::render_strimzi_resources_for_slice(slice_id),
            "Strimzi KafkaTopic & KafkaUser CRDs",
        ));
    }
    if deploy.otel {
        files.push(PlannedFile::new(
            join_prefix(prefix, "k8s/otel-monitor.yaml"),
            templates::render_otel_monitor(name, slice_id),
            "OpenTelemetry ServiceMonitor & OTLP config",
        ));
    }
    if deploy.keda {
        files.push(PlannedFile::new(
            join_prefix(prefix, "k8s/keda-scaledobject.yaml"),
            templates::render_keda_scaled_object(name, slice_id),
            "KEDA event-driven ScaledObject",
        ));
    }

    match target {
        DeployTarget::K8s => {}
        DeployTarget::Kustomize => {
            files.push(PlannedFile::new(
                join_prefix(prefix, "k8s/kustomization.yaml"),
                templates::render_k8s_base_kustomization(deploy),
                "Kustomize base for slice Kubernetes manifests",
            ));
            if deploy.strimzi {
                files.push(PlannedFile::new(
                    join_prefix(prefix, "strimzi/kustomization.yaml"),
                    templates::render_strimzi_base_kustomization(),
                    "Kustomize base for Strimzi CRDs",
                ));
            }
            files.push(PlannedFile::new(
                join_prefix(prefix, "kustomize/kustomization.yaml"),
                templates::render_kustomization(deploy),
                "Kustomize resource assembly",
            ));
        }
        DeployTarget::Helm => {
            files.push(PlannedFile::new(
                join_prefix(prefix, "helm/Chart.yaml"),
                templates::render_helm_chart(name),
                "Helm chart metadata",
            ));
            files.push(PlannedFile::new(
                join_prefix(prefix, "helm/values.yaml"),
                templates::render_helm_values(name, slice_id, deploy),
                "Helm chart values",
            ));
        }
    }

    files
}

fn join_prefix(prefix: &str, rel: &str) -> PathBuf {
    if prefix.is_empty() {
        PathBuf::from(rel)
    } else {
        Path::new(prefix).join(rel)
    }
}

// ---------------------------------------------------------------------------
// Thin I/O Executor
// ---------------------------------------------------------------------------

/// Applies a pure file plan to `root`, honoring `--dry-run` and `--force`.
pub fn apply_plan(
    root: &Path,
    files: &[PlannedFile],
    dry_run: bool,
    force: bool,
) -> Result<PlanSummary, CliError> {
    let mut entries = Vec::with_capacity(files.len());

    for file in files {
        let dest = root.join(&file.rel_path);
        let exists = dest.exists();
        let bytes = file.content.len();

        let status = if dry_run {
            if exists {
                FileStatus::WouldOverwrite
            } else {
                FileStatus::WouldCreate
            }
        } else if exists && !force {
            FileStatus::SkippedExisting
        } else {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
            }
            fs::write(&dest, &file.content).map_err(|e| CliError::io(&dest, e))?;
            if exists {
                FileStatus::Overwritten
            } else {
                FileStatus::Created
            }
        };

        entries.push(PlanEntry {
            rel_path: file.rel_path.clone(),
            status,
            bytes,
            description: file.description.clone(),
        });
    }

    Ok(PlanSummary {
        root: root.to_path_buf(),
        dry_run,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naming_helpers_convert_consistently() {
        let id = normalize_slice_id("Access-Requests").expect("valid slice id");
        assert_eq!(id.as_str(), "access_requests");
        assert_eq!(to_kebab_case("access_requests"), "access-requests");
        assert_eq!(to_kebab_case("ApproveAccess"), "approve-access");
        assert_eq!(to_snake_case("ApproveAccess"), "approve_access");
        assert_eq!(to_pascal_case("portico-access-request-card"), "PorticoAccessRequestCard");
        assert_eq!(default_widget_tag(&id).as_str(), "portico-access-requests-card");
    }

    #[test]
    fn resource_and_deploy_csv_parsers_reject_unknown_values() {
        let res = ResourceSet::parse_csv("postgres,valkey,kafka,qdrant").expect("valid");
        assert!(res.postgres && res.valkey && res.kafka && res.qdrant);
        assert!(ResourceSet::parse_csv("mongo").is_err());

        let dep = DeploySet::parse_csv("k8s,mtls,strimzi,otel,keda").expect("valid");
        assert!(dep.k8s && dep.mtls && dep.strimzi && dep.otel && dep.keda);
        assert!(DeploySet::parse_csv("nomad").is_err());
    }

    #[test]
    fn merge_widget_into_manifest_and_roc_js_toml_preserve_existing_and_guard_duplicates() {
        let slice = SliceId::parse("catalog_overview").unwrap();
        let starter_tag = WidgetTag::parse("portico-catalog-overview-card").unwrap();
        let manifest = templates::build_slice_manifest(
            &slice,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet::default(),
            CompositionPolicy::Composable,
            NavGroup::Discover,
            true,
            Some((
                &starter_tag,
                WidgetRuntime::RocWc,
                false,
                "PorticoCatalogOverviewCard",
            )),
        );
        let starter_json = manifest.to_json_pretty();
        let starter_toml =
            templates::render_portal_roc_js_toml("PorticoCatalogOverviewCard", &starter_tag, false);

        let spec = GenWidgetSpec {
            tag: WidgetTag::parse("portico-kpi-pulse").unwrap(),
            slice: Some(slice.clone()),
            runtime: WidgetRuntime::RocWc,
            mount: MountKind::None,
            arrow_mode: None,
            zoomable: false,
        };

        // 1. Clean merge adds the new widget while preserving starter entries.
        let merged_json = merge_widget_into_manifest(&starter_json, &spec, &slice, true, false)
            .expect("merge new widget into manifest");
        let parsed = CapabilityManifest::from_json(&merged_json).expect("valid merged JSON");
        assert!(parsed.validate_manifest().is_empty());
        assert_eq!(parsed.widgets.len(), 2);
        assert_eq!(parsed.widgets[0].tag.as_str(), "portico-catalog-overview-card");
        assert_eq!(parsed.widgets[1].tag.as_str(), "portico-kpi-pulse");
        assert_eq!(parsed.widgets[1].runtime, WidgetRuntime::RocWc);
        assert_eq!(parsed.widgets[1].entry, "/static/gen/PorticoKpiPulse.js");

        let merged_toml = merge_widget_into_roc_js_toml(&starter_toml, &spec, false)
            .expect("merge new component into roc-forge.toml");
        let tags = extract_roc_js_component_tags(&merged_toml);
        assert!(tags.contains("portico-catalog-overview-card"));
        assert!(tags.contains("portico-kpi-pulse"));
        assert!(merged_toml.contains("module = \"PorticoKpiPulse\""));

        // 2. Duplicate without `--force` fails cleanly with actionable message.
        let dup_manifest = merge_widget_into_manifest(&merged_json, &spec, &slice, true, false)
            .expect_err("duplicate manifest widget without --force must fail");
        assert!(dup_manifest.to_string().contains("--force"));

        let dup_toml = merge_widget_into_roc_js_toml(&merged_toml, &spec, false)
            .expect_err("duplicate roc-forge.toml component without --force must fail");
        assert!(dup_toml.to_string().contains("--force"));

        // 3. `--force` replaces cleanly in place without duplicating entries.
        let forced_json = merge_widget_into_manifest(&merged_json, &spec, &slice, true, true)
            .expect("force replace manifest widget");
        let reparsed = CapabilityManifest::from_json(&forced_json).unwrap();
        assert_eq!(reparsed.widgets.len(), 2);

        let forced_toml = merge_widget_into_roc_js_toml(&merged_toml, &spec, true)
            .expect("force replace roc-forge.toml component");
        assert_eq!(forced_toml.matches("[component.portico-kpi-pulse]").count(), 1);
        assert_eq!(
            forced_toml.matches("[component.portico-catalog-overview-card]").count(),
            1
        );
    }
}
