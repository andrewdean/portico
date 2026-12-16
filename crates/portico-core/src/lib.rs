//! `portico-core`: Zero-dependency core architecture primitives for the
//! Portico Web & Vertical-Slice Micro-Frontend Portal Framework.
//!
//! Designed with idiomatic functional Rust:
//! - Parse-don't-validate domain newtypes (`types`)
//! - First-order `Principal` ADT, extensible Cedar `RoleRegistry`, and thread-safe `AuditLedger` (`security`)
//! - Zero-dependency Cedar policy parser & strict Subject ∩ Agent OBO evaluator (`cedar`)
//! - Capability-Based Security, compile-time Typestate `AuthPipeline`, instant `RevocationStore`,
//!   HMAC-SHA256 `SignedWireToken`, and multi-widget HATEOAS minting (`capability`)
//! - 3-kind Control-Plane Bus (`PorticoCmd`, `PorticoQuery`, `PorticoEvent`) (`bus`)
//! - Canonical `CapabilityManifest` (`portico-slice.json`) ADT, JSON round-tripper, and validator (`manifest`)
//! - Declarative typed forms mapped bidirectionally to workflow state (`forms`)
//! - Type-driven workflow engine AST, parse-time DAG invariants, and compile-time typestate (`workflow`)
//! - Zero-dependency JSON & YAML 1.2 subset parsers (`json`, `yaml`)
//! - Feature flags, organizational taxonomy hierarchy, user directory, mentions, and federated search primitives.

pub mod agent;
pub mod bus;
pub mod capability;
pub mod cedar;
pub mod constants;
pub mod feature_flags;
pub mod forms;
pub mod generated;
pub mod json;
pub mod manifest;
pub mod mentions;
pub mod script;
pub mod search;
pub mod security;
pub mod taxonomy;
pub mod types;
pub mod users;
pub mod workflow;
pub mod yaml;

pub use agent::{
    AGENT_KERNEL_DDL, AgentError, AgentMode, AgentRunId, AgentSessionId, AgentSpanId,
    AgentTraceId, AutonomyTier, BudgetPolicy, BudgetViolation, DEFAULT_AGENT_DISPLAY_NAME,
    DEFAULT_AGENT_ID, DEFAULT_MODEL_DEEP, DEFAULT_MODEL_FAST, DEFAULT_MODEL_STANDARD,
    HitlDecision, MandateId, MandateStatus, ModelTier, RunStatus, SpanKind, TokenUsage,
    TriggerSpec, W3C_TRACE_ID_LEN,
};
pub use bus::{
    BusChannel, BusError, CachePolicy, ControlPlaneBus, PorticoCmd, PorticoEvent, PorticoQuery,
};
pub use capability::{
    ActionCapability, ArrowQueryMode, ArrowStreamCapability, AuthPipeline, Authenticated,
    AuthenticatedContext, Authorized, AuthorizedGrant, CapError, DatasetWidgetCaps, HateoasCap,
    RevocationStore, SignedWireToken, Unverified, mint_dataset_widget_caps,
};
pub use cedar::{
    ActionMatcher, CedarError, CedarEvaluator, ClsProjection, Condition, Effect, EffectiveAuthz,
    Policy, PolicySet, PrincipalMatcher, QdrantAclFilter, ResourceKind, ResourceMatcher,
    RlsPredicate,
};
pub use feature_flags::{
    FeatureFlagDef, FeatureFlagError, FeatureFlagRegistry, FlagEvalContext, FlagEvaluation,
    FlagKey, FlagMatchReason, FlagScope, FlagState, FlagTargeting, MAX_FLAG_KEY_LEN,
    MAX_ROLLOUT_PCT, RolloutPercentage, deterministic_rollout_bucket, evaluate_flag,
    parse_env_flag_overrides,
};
pub use forms::{
    FieldKind, FieldValidationError, FormError, FormFieldSpec, FormSchema, ParsedFormSubmission,
    SelectOption, StateBinding, TypedFieldValue, Validated,
};
pub use generated::form_types::{
    AssetRef, BoundedMeasure, CalendarYear, CertificationPeriod, CertificationScope,
    CommitmentStatus, CompliancePillar, DataClassification as FormDataClassification,
    DelegationRef, DemandCategory, DemandStage, DqIncidentSeverity, DqIncidentStatus,
    EffortTshirt, EntityRefKind, MaturityLevel, MeasureKind, PartitionKey, PhysicalBindingKind,
    PriorityTier, Quarter, QuestionCategory, QuestionStatus, SchemaTarget, SchemaTargetKind,
    ScopedSlaTarget, SemVerValue, SlaDimension, SlaMeasurement, SlaTargetValue, SliceRef,
    SuggestionStatus, TaxonomyScope, TaxonomySelectConstraint, TermScope, TermStatus, TimeUnit,
    WaiverStatus, WorkTrackerProvider,
};
pub use json::{JsonParseError, JsonValue};
pub use manifest::{
    AgentPolicy, BreadcrumbSpec, CapabilityManifest, CompositionPolicy, KafkaConsumeSpec,
    KafkaProduceSpec, KafkaSpec, ManifestError, ManifestViolation, NavItemSpec, NavigationSpec,
    PostgresSpec, RouteSpec, SearchDeepLinkWidget, SearchFacetSpec, SearchFieldSpec, SearchSpec,
    SecuritySpec, ServiceSpec, ServiceTransport, SliceImpl, StorageSpec, ValkeySpec, WidgetRuntime,
    WidgetSizing, WidgetSpec,
};
pub use mentions::{
    MentionDirectoryEntry, MentionRoleKind, MentionTarget, ParsedMention, ResolvedMentionRecipient,
    domain_mention_code, extract_mentions, format_role_mention_token, parse_mention_token,
    resolve_mention_recipients, resolve_mention_recipients_with_users, sub_domain_mention_slug,
    taxonomy_mention_directory,
};
pub use script::{
    MAX_SCRIPT_ID_LEN, SCRIPT_REGISTRY_DDL, ScriptEngineChoice, ScriptId, ScriptSpec,
    ScriptSpecError, ScriptStatus, ScriptTierKind, ScriptVersion,
};
pub use search::{
    AcronymRule, BOOST_AUTHORITATIVE_SOR, BOOST_CERTIFIED, BOOST_ONTOLOGY_DIRECT,
    BOOST_ONTOLOGY_HOP, DocumentAccessPosture, ExpandedTerm, ExpansionKind, FacetField,
    HomonymEntry, HomonymSense, LexiconEntryStatus, MatchReason, ObjectKeyAliasRule,
    OntologyConceptExpansion, QueryUnderstanding, SearchContentType, SearchLexicon, SearchSort,
    SearchTabGroup, SynonymRing, WEIGHT_ACRONYM, WEIGHT_EXACT, WEIGHT_KEY_ALIAS,
    WEIGHT_ONTOLOGY_NARROWER, WEIGHT_ONTOLOGY_RELATED, WEIGHT_SYNONYM, canonicalize_compute_engine,
    canonicalize_storage_format, dq_band_label, dq_score_to_band, humanize_facet_value,
    merge_multi_facet_value,
};
pub use security::{
    AuditChainReport, AuditDecision, AuditLedger, AuditRecord, AuditSink, GENESIS_PREV_HASH,
    Principal, RoleDefinition, RoleRegistry, VisualAccent,
};
pub use taxonomy::{
    DomainEntry, DomainTaxonomyRegistry, MAX_TAXONOMY_ID_LEN, RoleAssignment, SubDomainEntry,
    TaxonomyError, TaxonomyId, TaxonomyRoleBinding,
};
pub use types::{
    ActionName, AgentId, BranchId, BusTopic, ColumnName, DatasetId, DelegationId, DomainScope,
    FieldKey, FormSchemaId, PersonaId, RoleName, RoutePattern, SliceId, StatePath, StepId, TaskId,
    TimerId, TopicName, TypeError, UserId, WidgetTag, WorkflowDefId, WorkflowInstanceId,
    WorkflowVersion,
};
pub use users::{
    FullName, UserDirectory, UserIdentityError, UserInitials, UserProfileRecord,
    is_initials_in_poor_taste,
};
pub use workflow::{
    Active, ActiveToken, AssigneeTarget, ChildWorkflowLink, EscalationTier, ExpirationAction,
    ForkJoinState, GuardedBranch, JoinPolicy, ParallelBranch, Pending, PersistedWorkflow,
    PredicateExpr, PredicateOp, QuorumRule, RawWorkflowDef, RecipientSpec, ScheduledTimer,
    ServiceActionSpec, SlaPolicy, SodPolicy, SubWorkflowBranch, TaskKind, TaskOutcome, TaskRecord,
    TaskStatus, TerminalOutcome, Terminated, TimerKind, ValidatedWorkflowDef, WorkflowDefError,
    WorkflowEffect, WorkflowExecError, WorkflowInstance, WorkflowInstanceSnapshot, WorkflowNode,
    WorkflowStatus, WorkflowTransitionResult, register_roc_predicate_evaluator,
};
pub use yaml::{YamlError, parse_yaml, parse_yaml_or_json};
