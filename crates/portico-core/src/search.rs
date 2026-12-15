//! Pure, zero-dependency domain ADTs and linguistic lexicon engine for
//! Discover → Faceted Search (`/search`), `Cmd+K` hybrid search, and AI Copilot MCP search.
//!
//! Covers:
//! - Canonical 12-type [`SearchContentType`] and 6-tab [`SearchTabGroup`] taxonomy
//! - Closed [`FacetField`] registry and [`SearchSort`] ordering
//! - Two-tier [`DocumentAccessPosture`] (Discovery vs. Data Read Access)
//! - Runtime data-driven [`SearchLexicon`] (synonym rings, acronym expansions,
//!   object key aliases, ontology concept hierarchies, and homonym/polyseme disambiguation)
//! - Weighted [`ExpandedTerm`] query understanding and explainable [`MatchReason`] provenance

use std::collections::{BTreeMap, BTreeSet};

use crate::json::JsonValue;

/// Ranking boost weights for expanded query terms (exact matches always dominate).
pub const WEIGHT_EXACT: f64 = 1.0;
pub const WEIGHT_ACRONYM: f64 = 0.85;
pub const WEIGHT_SYNONYM: f64 = 0.75;
pub const WEIGHT_KEY_ALIAS: f64 = 0.70;
pub const WEIGHT_ONTOLOGY_NARROWER: f64 = 0.60;
pub const WEIGHT_ONTOLOGY_RELATED: f64 = 0.40;

/// Calibrated bounded governance & ontology ranking multipliers.
pub const BOOST_AUTHORITATIVE_SOR: f64 = 0.15;
pub const BOOST_CERTIFIED: f64 = 0.08;
pub const BOOST_ONTOLOGY_DIRECT: f64 = 0.12;
pub const BOOST_ONTOLOGY_HOP: f64 = 0.06;

// ---------------------------------------------------------------------------
// Canonical Content Types & UI Tab Groups
// ---------------------------------------------------------------------------

/// Canonical content types indexed across the entire `Portico` Portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SearchContentType {
    Dataset,
    UnstructuredCollection,
    DataProduct,
    DataContract,
    SemanticMetric,
    SemanticView,
    GlossaryTerm,
    OntologyNode,
    Domain,
    SubDomain,
    CedarPolicy,
    Workflow,
    GovernanceArtifact,
}

impl SearchContentType {
    /// Ordered list of all canonical content types.
    pub const ALL: [Self; 13] = [
        Self::Dataset,
        Self::UnstructuredCollection,
        Self::DataProduct,
        Self::DataContract,
        Self::SemanticMetric,
        Self::SemanticView,
        Self::GlossaryTerm,
        Self::OntologyNode,
        Self::Domain,
        Self::SubDomain,
        Self::CedarPolicy,
        Self::Workflow,
        Self::GovernanceArtifact,
    ];

    /// Parses a canonical or legacy entity-type slug into a [`SearchContentType`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dataset" | "catalog_asset" => Some(Self::Dataset),
            "unstructured_collection" | "unstructured" | "ontology_anchored_media" => {
                Some(Self::UnstructuredCollection)
            }
            "data_product" | "marketplace_product" | "product" => Some(Self::DataProduct),
            "data_contract" | "contract" | "odcs_contract" => Some(Self::DataContract),
            "semantic_metric" | "metric" => Some(Self::SemanticMetric),
            "semantic_view" | "uc_metric_view" | "metric_view" => Some(Self::SemanticView),
            "glossary_term" | "glossary" | "business_term" => Some(Self::GlossaryTerm),
            "ontology_node" | "ontology" | "concept" | "object_type" | "action_type" => {
                Some(Self::OntologyNode)
            }
            "domain" => Some(Self::Domain),
            "sub_domain" | "subdomain" => Some(Self::SubDomain),
            "cedar_policy" | "policy" => Some(Self::CedarPolicy),
            "workflow" | "access_request" | "workflow_definition" | "workflow_instance" => {
                Some(Self::Workflow)
            }
            "governance_artifact" | "dq_incident" | "connector" | "domain_demand"
            | "sla_certification" | "qa_thread" => Some(Self::GovernanceArtifact),
            _ => None,
        }
    }

    /// Canonical wire slug stored in `content_type` facets and URL parameters.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dataset => "dataset",
            Self::UnstructuredCollection => "unstructured_collection",
            Self::DataProduct => "data_product",
            Self::DataContract => "data_contract",
            Self::SemanticMetric => "semantic_metric",
            Self::SemanticView => "semantic_view",
            Self::GlossaryTerm => "glossary_term",
            Self::OntologyNode => "ontology_node",
            Self::Domain => "domain",
            Self::SubDomain => "sub_domain",
            Self::CedarPolicy => "cedar_policy",
            Self::Workflow => "workflow",
            Self::GovernanceArtifact => "governance_artifact",
        }
    }

    /// Human-readable display label for facet chips and result badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dataset => "Datasets",
            Self::UnstructuredCollection => "Unstructured Collections",
            Self::DataProduct => "Data Products",
            Self::DataContract => "Data Contracts",
            Self::SemanticMetric => "Semantic Metrics",
            Self::SemanticView => "Semantic & UC Views",
            Self::GlossaryTerm => "Glossary Terms",
            Self::OntologyNode => "Ontology Nodes",
            Self::Domain => "Domains",
            Self::SubDomain => "Sub-Domains",
            Self::CedarPolicy => "Cedar Policies",
            Self::Workflow => "Workflows & Requests",
            Self::GovernanceArtifact => "Governance Artifacts",
        }
    }

    /// Singular badge label shown on individual search result cards.
    pub const fn singular_label(self) -> &'static str {
        match self {
            Self::Dataset => "Dataset",
            Self::UnstructuredCollection => "Unstructured",
            Self::DataProduct => "Data Product",
            Self::DataContract => "Contract",
            Self::SemanticMetric => "Semantic Metric",
            Self::SemanticView => "Semantic View",
            Self::GlossaryTerm => "Glossary Term",
            Self::OntologyNode => "Ontology",
            Self::Domain => "Domain",
            Self::SubDomain => "Sub-Domain",
            Self::CedarPolicy => "Cedar Policy",
            Self::Workflow => "Workflow",
            Self::GovernanceArtifact => "Governance",
        }
    }

    /// High-level UI tab group to which this content type belongs.
    pub const fn tab_group(self) -> SearchTabGroup {
        match self {
            Self::Dataset | Self::UnstructuredCollection => SearchTabGroup::DataAssets,
            Self::DataProduct | Self::DataContract => SearchTabGroup::ProductsContracts,
            Self::SemanticMetric | Self::SemanticView => SearchTabGroup::SemanticMetrics,
            Self::GlossaryTerm | Self::OntologyNode | Self::Domain | Self::SubDomain => {
                SearchTabGroup::GlossaryOntology
            }
            Self::CedarPolicy | Self::Workflow | Self::GovernanceArtifact => {
                SearchTabGroup::PoliciesGovernance
            }
        }
    }
}

/// Top-level horizontal tab groups on `/search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SearchTabGroup {
    #[default]
    All,
    DataAssets,
    ProductsContracts,
    SemanticMetrics,
    GlossaryOntology,
    PoliciesGovernance,
}

impl SearchTabGroup {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::DataAssets,
        Self::ProductsContracts,
        Self::SemanticMetrics,
        Self::GlossaryOntology,
        Self::PoliciesGovernance,
    ];

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "data_assets" | "assets" | "data" => Self::DataAssets,
            "products_contracts" | "products" | "contracts" => Self::ProductsContracts,
            "semantic_metrics" | "semantic" | "metrics" => Self::SemanticMetrics,
            "glossary_ontology" | "glossary" | "ontology" => Self::GlossaryOntology,
            "policies_governance" | "governance" | "policies" => Self::PoliciesGovernance,
            _ => Self::All,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::DataAssets => "data_assets",
            Self::ProductsContracts => "products_contracts",
            Self::SemanticMetrics => "semantic_metrics",
            Self::GlossaryOntology => "glossary_ontology",
            Self::PoliciesGovernance => "policies_governance",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::DataAssets => "Data Assets",
            Self::ProductsContracts => "Products & Contracts",
            Self::SemanticMetrics => "Semantic & Metrics",
            Self::GlossaryOntology => "Glossary & Ontology",
            Self::PoliciesGovernance => "Policies & Governance",
        }
    }

    pub const fn matches_content_type(self, ct: SearchContentType) -> bool {
        match self {
            Self::All => true,
            other => matches!(
                (other, ct.tab_group()),
                (Self::DataAssets, Self::DataAssets)
                    | (Self::ProductsContracts, Self::ProductsContracts)
                    | (Self::SemanticMetrics, Self::SemanticMetrics)
                    | (Self::GlossaryOntology, Self::GlossaryOntology)
                    | (Self::PoliciesGovernance, Self::PoliciesGovernance)
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Closed Facet Registry & Sort Modes
// ---------------------------------------------------------------------------

/// Canonical facet fields supported by `/search` and `HybridSearchEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FacetField {
    ContentType,
    DomainId,
    SubDomainId,
    Classification,
    TrustBadge,
    Structure,
    Modality,
    Engine,
    StorageFormat,
    DqBand,
    Perspective,
    Additivity,
    Regulation,
    OntologyConcept,
    OntologyObject,
    LifecycleStatus,
    Owner,
    Steward,
    PolicyPosture,
}

impl FacetField {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "content_type" | "type" | "entity_type" => Some(Self::ContentType),
            "domain_id" | "domain" => Some(Self::DomainId),
            "sub_domain_id" | "sub_domain" | "subdomain" => Some(Self::SubDomainId),
            "classification" | "tier" => Some(Self::Classification),
            "trust_badge" | "trust" => Some(Self::TrustBadge),
            "structure" | "data_structure" => Some(Self::Structure),
            "modality" => Some(Self::Modality),
            "engine" => Some(Self::Engine),
            "storage_format" | "format" | "table_format" => Some(Self::StorageFormat),
            "dq_band" | "dq" => Some(Self::DqBand),
            "perspective" => Some(Self::Perspective),
            "additivity" => Some(Self::Additivity),
            "regulation" | "reg" | "regulatory" => Some(Self::Regulation),
            "ontology_concept" | "concept" => Some(Self::OntologyConcept),
            "ontology_object" | "object" => Some(Self::OntologyObject),
            "lifecycle_status" | "status" => Some(Self::LifecycleStatus),
            "owner" => Some(Self::Owner),
            "steward" => Some(Self::Steward),
            "policy_posture" | "posture" | "access" => Some(Self::PolicyPosture),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContentType => "content_type",
            Self::DomainId => "domain_id",
            Self::SubDomainId => "sub_domain_id",
            Self::Classification => "classification",
            Self::TrustBadge => "trust_badge",
            Self::Structure => "structure",
            Self::Modality => "modality",
            Self::Engine => "engine",
            Self::StorageFormat => "storage_format",
            Self::DqBand => "dq_band",
            Self::Perspective => "perspective",
            Self::Additivity => "additivity",
            Self::Regulation => "regulation",
            Self::OntologyConcept => "ontology_concept",
            Self::OntologyObject => "ontology_object",
            Self::LifecycleStatus => "lifecycle_status",
            Self::Owner => "owner",
            Self::Steward => "steward",
            Self::PolicyPosture => "policy_posture",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ContentType => "Content Type",
            Self::DomainId => "Domain",
            Self::SubDomainId => "Sub-Domain",
            Self::Classification => "Classification",
            Self::TrustBadge => "Governance & Trust",
            Self::Structure => "Data Structure",
            Self::Modality => "Media Modality",
            Self::Engine => "Compute Engine",
            Self::StorageFormat => "Storage & Table Format",
            Self::DqBand => "Data Quality Band",
            Self::Perspective => "Semantic Perspective",
            Self::Additivity => "Metric Additivity",
            Self::Regulation => "Regulatory Framework",
            Self::OntologyConcept => "Ontology Concept",
            Self::OntologyObject => "Ontology Object Type",
            Self::LifecycleStatus => "Lifecycle Status",
            Self::Owner => "Owner",
            Self::Steward => "Steward",
            Self::PolicyPosture => "Access & Policy Posture",
        }
    }

    /// Returns `true` for facets expanded by default in the left rail.
    pub const fn is_primary(self) -> bool {
        matches!(
            self,
            Self::ContentType
                | Self::DomainId
                | Self::SubDomainId
                | Self::Classification
                | Self::TrustBadge
        )
    }
}

/// Deterministic sort order for `/search` results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchSort {
    #[default]
    Relevance,
    DqScoreDesc,
    TrustFirst,
    TitleAsc,
}

impl SearchSort {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dq" | "dq_desc" | "dq_score_desc" => Self::DqScoreDesc,
            "trust" | "trust_first" => Self::TrustFirst,
            "title" | "title_asc" | "az" => Self::TitleAsc,
            _ => Self::Relevance,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relevance => "relevance",
            Self::DqScoreDesc => "dq_score_desc",
            Self::TrustFirst => "trust_first",
            Self::TitleAsc => "title_asc",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Relevance => "Relevance (Hybrid + Ontology)",
            Self::DqScoreDesc => "Data Quality (High → Low)",
            Self::TrustFirst => "Trust & Authoritative SoR",
            Self::TitleAsc => "Title (A → Z)",
        }
    }
}

/// Maps an optional 0..=100 Data Quality score to its canonical `dq_band` facet value.
pub const fn dq_score_to_band(score: Option<u8>) -> &'static str {
    match score {
        Some(90..=100) => "high_90_plus",
        Some(75..=89) => "moderate_75_89",
        Some(50..=74) => "attention_50_74",
        Some(_) => "critical_below_50",
        None => "unscored",
    }
}

/// Human-readable label for a canonical `dq_band` facet value.
pub fn dq_band_label(band: &str) -> &'static str {
    match band {
        "high_90_plus" | "excellent_95_plus" => "90–100% High Quality",
        "moderate_75_89" | "healthy_85_94" => "75–89% Moderate",
        "attention_50_74" | "attention_below_85" => "50–74% Needs Attention",
        "critical_below_50" => "< 50% Critical",
        _ => "Unscored",
    }
}

/// Normalizes a raw engine/storage string into a canonical **Compute Engine** name.
///
/// File and table formats (`Apache Iceberg`, `Parquet`, `Delta Lake`, object stores) return `None`
/// here and are classified under [`canonicalize_storage_format`] instead.
pub fn canonicalize_compute_engine(raw: &str) -> Option<&'static str> {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if low.contains("databricks") {
        Some("Databricks")
    } else if low.contains("snowflake") {
        Some("Snowflake")
    } else if low.contains("datafusion") {
        Some("DataFusion")
    } else if low.contains("postgres") {
        Some("PostgreSQL")
    } else if low.contains("kafka") || low.contains("redpanda") {
        Some("Kafka / Redpanda")
    } else if low.contains("trino") {
        Some("Trino")
    } else if low.contains("spark") {
        Some("Apache Spark")
    } else if low.contains("duckdb") {
        Some("DuckDB")
    } else {
        None
    }
}

/// Normalizes a raw engine/storage string into a canonical **Storage & Table Format** name.
pub fn canonicalize_storage_format(raw: &str) -> Option<&'static str> {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if low.contains("iceberg") {
        Some("Apache Iceberg")
    } else if low.contains("delta") {
        Some("Delta Lake")
    } else if low.contains("parquet") {
        Some("Parquet")
    } else if low.contains("arrow") {
        Some("Apache Arrow")
    } else if low.contains("worm")
        || low.contains("object store")
        || low.contains("object_store")
        || low.contains("gcs")
        || low.contains("google cloud storage")
        || low.contains("s3")
        || low.contains("minio")
        || low.contains("rustfs")
    {
        Some("Object Store (S3 / GCS)")
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Two-Tier Discovery vs. Read Access Posture & Match Provenance
// ---------------------------------------------------------------------------

/// Effective access posture for a discoverable search hit.
///
/// Hidden/unauthorized documents are excluded prior to constructing this type,
/// making zero-leak enforcement unbypassable by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentAccessPosture {
    /// Caller holds both metadata discovery AND direct data read/query permission.
    DirectRead {
        cls_masked: bool,
        rls_filtered: bool,
        aggregate_safe: bool,
    },
    /// Caller may discover safe metadata only; reading data requires a governed workflow.
    DiscoverableRequestAccess {
        workflow_def_id: String,
        required_action: String,
    },
}

impl DocumentAccessPosture {
    pub const fn is_direct_read(&self) -> bool {
        matches!(self, Self::DirectRead { .. })
    }

    pub const fn is_requestable(&self) -> bool {
        matches!(self, Self::DiscoverableRequestAccess { .. })
    }

    /// Canonical `policy_posture` facet tokens derived from this posture.
    pub fn posture_facet_tokens(&self) -> Vec<&'static str> {
        match self {
            Self::DirectRead {
                cls_masked,
                rls_filtered,
                aggregate_safe,
            } => {
                let mut tokens = vec!["direct_access"];
                if *cls_masked {
                    tokens.push("cls_masked");
                }
                if *rls_filtered {
                    tokens.push("rls_filtered");
                }
                if *aggregate_safe {
                    tokens.push("aggregate_safe");
                }
                tokens
            }
            Self::DiscoverableRequestAccess { .. } => vec!["workflow_requestable"],
        }
    }
}

/// Explainable match provenance attached to each ranked search hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchReason {
    ExactTitle,
    ExactIdentifier {
        field: String,
    },
    AcronymExpansion {
        acronym: String,
        expanded: String,
    },
    GlossarySynonym {
        matched: String,
        canonical: String,
        term_id: Option<String>,
    },
    ObjectKeyAlias {
        alias: String,
        canonical_key: String,
    },
    OntologyHierarchy {
        relation: String,
        concept_name: String,
    },
    ColumnOrFieldMatch {
        field_name: String,
    },
    AuthoritativeSoR,
}

impl MatchReason {
    /// Concise human-readable badge text for search hit cards.
    pub fn badge_text(&self) -> String {
        match self {
            Self::ExactTitle => "Exact title".to_owned(),
            Self::ExactIdentifier { field } => format!("ID: {field}"),
            Self::AcronymExpansion { acronym, expanded } => {
                format!("Acronym {acronym} → {expanded}")
            }
            Self::GlossarySynonym {
                matched, canonical, ..
            } => format!("Synonym \"{matched}\" → {canonical}"),
            Self::ObjectKeyAlias {
                alias,
                canonical_key,
            } => format!("Key alias {alias} → {canonical_key}"),
            Self::OntologyHierarchy {
                relation,
                concept_name,
            } => format!("Ontology ({relation}): {concept_name}"),
            Self::ColumnOrFieldMatch { field_name } => format!("Field: {field_name}"),
            Self::AuthoritativeSoR => "Authoritative SoR".to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime Data-Driven Linguistic Lexicon (Synonyms, Acronyms, Homonyms)
// ---------------------------------------------------------------------------

/// Lifecycle state for steward-governed lexicon entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LexiconEntryStatus {
    Proposed,
    #[default]
    Approved,
    Deprecated,
}

impl LexiconEntryStatus {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proposed" | "draft" | "in_review" => Self::Proposed,
            "deprecated" | "archived" => Self::Deprecated,
            _ => Self::Approved,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Approved => "approved",
            Self::Deprecated => "deprecated",
        }
    }
}

/// Symmetric equivalence set of domain synonyms (e.g., `["equity", "equities", "stock"]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynonymRing {
    pub id: String,
    pub terms: Vec<String>,
    pub domain_scope: Option<String>,
    pub glossary_term_id: Option<String>,
    pub status: LexiconEntryStatus,
}

/// Directional acronym-to-phrase expansion (e.g., `"TCA"` → `"Transaction Cost Analysis"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcronymRule {
    pub id: String,
    pub acronym: String,
    pub expansion: String,
    pub domain_id: Option<String>,
    pub glossary_term_id: Option<String>,
    pub status: LexiconEntryStatus,
}

/// One disambiguating sense of a homonym or polysemous term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomonymSense {
    pub id: String,
    pub label: String,
    pub description: String,
    pub filter_facet: String,
    pub filter_value: String,
}

/// Ambiguous term with multiple distinct institutional senses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomonymEntry {
    pub id: String,
    pub term: String,
    pub display_label: String,
    pub reason: String,
    pub domain_scope: Option<String>,
    pub senses: Vec<HomonymSense>,
    pub status: LexiconEntryStatus,
}

/// Canonical object-type key alias mapping (e.g., `portfolio_id` → `fund_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectKeyAliasRule {
    pub alias: String,
    pub canonical_key: String,
    pub object_type_id: String,
    pub object_display_name: String,
}

/// Ontology concept hierarchy expansion link harvested from `OntologyGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OntologyConceptExpansion {
    pub trigger_terms: Vec<String>,
    pub concept_id: String,
    pub concept_name: String,
    pub narrower_terms: Vec<(String, String)>,
    pub related_terms: Vec<(String, String)>,
}

/// Kind of query expansion applied to a raw user search token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpansionKind {
    Exact,
    AcronymExpansion {
        source: String,
        glossary_term_id: Option<String>,
    },
    GlossarySynonym {
        source: String,
        canonical: String,
        glossary_term_id: Option<String>,
    },
    ObjectKeyAlias {
        source: String,
        canonical_key: String,
        object_type_id: String,
    },
    OntologyNarrower {
        source_concept: String,
        target_concept: String,
    },
    OntologyRelated {
        source_concept: String,
        target_concept: String,
    },
}

/// One weighted search term produced by [`SearchLexicon::understand_query`].
#[derive(Debug, Clone, PartialEq)]
pub struct ExpandedTerm {
    pub term: String,
    pub weight: f64,
    pub kind: ExpansionKind,
}

/// Structured result of parsing and expanding a user search query.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryUnderstanding {
    pub raw_query: String,
    /// Remaining free-text query after extracting inline `key:value` shortcuts.
    pub free_text: String,
    /// Inline filters extracted from tokens like `domain:ig`, `tier:confidential`, `type:glossary`.
    pub inline_filters: Vec<(String, String)>,
    /// Whether expansion was bypassed (quoted phrase or `exact_only` toggle).
    pub exact_only: bool,
    /// Weighted exact + expanded terms used by the sparse scorer.
    pub expanded_terms: Vec<ExpandedTerm>,
    /// Candidate homonym entries triggered by the query (before zero-leak count filtering).
    pub triggered_homonyms: Vec<HomonymEntry>,
}

/// Runtime-compiled lexicon uniting explicit `search-lexicon.json` / steward rules
/// with auto-harvested glossary synonyms/acronyms, semantic perspectives, and ontology links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchLexicon {
    pub synonym_rings: Vec<SynonymRing>,
    pub acronyms: Vec<AcronymRule>,
    pub homonyms: Vec<HomonymEntry>,
    pub key_aliases: Vec<ObjectKeyAliasRule>,
    pub ontology_expansions: Vec<OntologyConceptExpansion>,
}

impl SearchLexicon {
    /// Parses a `search-lexicon.json` document into a [`SearchLexicon`].
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let doc = JsonValue::parse(raw).map_err(|e| format!("invalid search lexicon JSON: {e}"))?;
        let root = doc
            .as_object()
            .ok_or_else(|| "search lexicon root must be a JSON object".to_owned())?;

        let mut lexicon = Self::default();

        if let Some(rings) = root.get("synonym_rings").and_then(JsonValue::as_array) {
            for item in rings {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let id = obj
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let terms: Vec<String> = obj
                    .get("terms")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                if terms.len() < 2 {
                    continue;
                }
                lexicon.synonym_rings.push(SynonymRing {
                    id: if id.is_empty() {
                        format!("syn-{}", lexicon.synonym_rings.len() + 1)
                    } else {
                        id
                    },
                    terms,
                    domain_scope: obj
                        .get("domain_scope")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    glossary_term_id: obj
                        .get("glossary_term_id")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    status: obj
                        .get("status")
                        .and_then(JsonValue::as_str)
                        .map_or(LexiconEntryStatus::Approved, LexiconEntryStatus::parse),
                });
            }
        }

        if let Some(acronyms) = root.get("acronyms").and_then(JsonValue::as_array) {
            for item in acronyms {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let acronym = obj
                    .get("acronym")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let expansion = obj
                    .get("expansion")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                if acronym.is_empty() || expansion.is_empty() {
                    continue;
                }
                let id = obj
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || format!("acr-{}", acronym.to_ascii_lowercase()),
                        str::to_owned,
                    );
                lexicon.acronyms.push(AcronymRule {
                    id,
                    acronym,
                    expansion,
                    domain_id: obj
                        .get("domain_id")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    glossary_term_id: obj
                        .get("glossary_term_id")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    status: obj
                        .get("status")
                        .and_then(JsonValue::as_str)
                        .map_or(LexiconEntryStatus::Approved, LexiconEntryStatus::parse),
                });
            }
        }

        if let Some(homonyms) = root.get("homonyms").and_then(JsonValue::as_array) {
            for item in homonyms {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let term = obj
                    .get("term")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if term.is_empty() {
                    continue;
                }
                let senses: Vec<HomonymSense> = obj
                    .get("senses")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_object)
                            .filter_map(|s| {
                                let label = s.get("label")?.as_str()?.trim().to_owned();
                                let filter_facet =
                                    s.get("filter_facet")?.as_str()?.trim().to_owned();
                                let filter_value =
                                    s.get("filter_value")?.as_str()?.trim().to_owned();
                                if label.is_empty()
                                    || filter_facet.is_empty()
                                    || filter_value.is_empty()
                                {
                                    return None;
                                }
                                Some(HomonymSense {
                                    id: s
                                        .get("id")
                                        .and_then(JsonValue::as_str)
                                        .map_or_else(
                                            || format!("{term}-{filter_value}"),
                                            str::to_owned,
                                        ),
                                    label,
                                    description: s
                                        .get("description")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or_default()
                                        .trim()
                                        .to_owned(),
                                    filter_facet,
                                    filter_value,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if senses.len() < 2 {
                    continue;
                }
                let id = obj
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| format!("hom-{term}"), str::to_owned);
                lexicon.homonyms.push(HomonymEntry {
                    id,
                    term: term.clone(),
                    display_label: obj
                        .get("display_label")
                        .and_then(JsonValue::as_str)
                        .map_or_else(|| term.to_ascii_uppercase(), str::to_owned),
                    reason: obj
                        .get("reason")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    domain_scope: obj
                        .get("domain_scope")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    senses,
                    status: obj
                        .get("status")
                        .and_then(JsonValue::as_str)
                        .map_or(LexiconEntryStatus::Approved, LexiconEntryStatus::parse),
                });
            }
        }

        Ok(lexicon)
    }

    /// Auto-harvests synonyms and acronyms from a business glossary term.
    pub fn harvest_glossary_term(
        &mut self,
        term_id: &str,
        name: &str,
        domain_id: &str,
        synonyms: &[String],
        acronyms: &[String],
    ) {
        let mut ring_terms: Vec<String> = Vec::new();
        ring_terms.push(name.trim().to_owned());
        for syn in synonyms {
            let trimmed = syn.trim();
            if !trimmed.is_empty() && !ring_terms.iter().any(|t| t.eq_ignore_ascii_case(trimmed)) {
                ring_terms.push(trimmed.to_owned());
            }
        }
        for acr in acronyms {
            let trimmed = acr.trim();
            if !trimmed.is_empty() {
                if !ring_terms.iter().any(|t| t.eq_ignore_ascii_case(trimmed)) {
                    ring_terms.push(trimmed.to_owned());
                }
                let already = self.acronyms.iter().any(|existing| {
                    existing.acronym.eq_ignore_ascii_case(trimmed)
                        && existing.expansion.eq_ignore_ascii_case(name)
                });
                if !already {
                    self.acronyms.push(AcronymRule {
                        id: format!("gloss-acr-{term_id}-{}", trimmed.to_ascii_lowercase()),
                        acronym: trimmed.to_owned(),
                        expansion: name.trim().to_owned(),
                        domain_id: (!domain_id.is_empty()).then(|| domain_id.to_owned()),
                        glossary_term_id: Some(term_id.to_owned()),
                        status: LexiconEntryStatus::Approved,
                    });
                }
            }
        }
        if ring_terms.len() >= 2 {
            self.synonym_rings.push(SynonymRing {
                id: format!("gloss-syn-{term_id}"),
                terms: ring_terms,
                domain_scope: (!domain_id.is_empty()).then(|| domain_id.to_owned()),
                glossary_term_id: Some(term_id.to_owned()),
                status: LexiconEntryStatus::Approved,
            });
        }
    }

    /// Registers an ontology object-type key alias (e.g., `portfolio_id` → `fund_id`).
    pub fn harvest_object_key_alias(
        &mut self,
        alias: &str,
        canonical_key: &str,
        object_type_id: &str,
        object_display_name: &str,
    ) {
        let alias_t = alias.trim();
        let canon_t = canonical_key.trim();
        if alias_t.is_empty() || canon_t.is_empty() || alias_t.eq_ignore_ascii_case(canon_t) {
            return;
        }
        if !self.key_aliases.iter().any(|existing| {
            existing.alias.eq_ignore_ascii_case(alias_t)
                && existing.canonical_key.eq_ignore_ascii_case(canon_t)
        }) {
            self.key_aliases.push(ObjectKeyAliasRule {
                alias: alias_t.to_owned(),
                canonical_key: canon_t.to_owned(),
                object_type_id: object_type_id.to_owned(),
                object_display_name: object_display_name.to_owned(),
            });
        }
    }

    /// Registers an ontology concept's narrower and related concept expansions.
    pub fn harvest_ontology_concept(&mut self, expansion: OntologyConceptExpansion) {
        if expansion.trigger_terms.is_empty()
            || (expansion.narrower_terms.is_empty() && expansion.related_terms.is_empty())
        {
            return;
        }
        self.ontology_expansions.push(expansion);
    }

    /// Parses inline field shortcuts, detects quoted exact phrases, expands approved
    /// acronyms/synonyms/key-aliases/ontology links, and surfaces matching homonyms.
    pub fn understand_query(&self, raw_query: &str, force_exact: bool) -> QueryUnderstanding {
        let trimmed = raw_query.trim();
        let quoted_exact =
            trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"');
        let exact_only = force_exact || quoted_exact;

        let mut inline_filters: Vec<(String, String)> = Vec::new();
        let mut free_tokens: Vec<String> = Vec::new();

        let stripped = if quoted_exact {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };

        for raw_tok in stripped.split_whitespace() {
            if !quoted_exact
                && let Some((prefix, val)) = raw_tok.split_once(':')
                && !val.trim().is_empty()
                && let Some(field) = FacetField::parse(prefix)
            {
                let normalized_val = match field {
                    FacetField::ContentType => SearchContentType::parse(val)
                        .map_or_else(|| val.trim().to_ascii_lowercase(), |ct| ct.as_str().to_owned()),
                    FacetField::Classification => val.trim().to_ascii_uppercase(),
                    _ => val.trim().to_ascii_lowercase(),
                };
                inline_filters.push((field.as_str().to_owned(), normalized_val));
                continue;
            }
            free_tokens.push(raw_tok.to_owned());
        }

        let free_text = free_tokens.join(" ");
        let normalized_phrase = free_text.trim().to_ascii_lowercase();
        let base_tokens: Vec<String> = free_tokens
            .iter()
            .map(|t| {
                t.trim_matches(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-')
                    .to_ascii_lowercase()
            })
            .filter(|t| !t.is_empty())
            .collect();

        let mut expanded_terms: Vec<ExpandedTerm> = Vec::new();
        let mut seen_terms: BTreeSet<String> = BTreeSet::new();

        for tok in &base_tokens {
            if seen_terms.insert(tok.clone()) {
                expanded_terms.push(ExpandedTerm {
                    term: tok.clone(),
                    weight: WEIGHT_EXACT,
                    kind: ExpansionKind::Exact,
                });
            }
        }

        // Homonym detection runs even if exact_only is false (and skips if quoted exact).
        let mut triggered_homonyms: Vec<HomonymEntry> = Vec::new();
        if !quoted_exact && !base_tokens.is_empty() {
            for hom in &self.homonyms {
                if hom.status != LexiconEntryStatus::Approved {
                    continue;
                }
                let matched = base_tokens.iter().any(|t| t == &hom.term)
                    || normalized_phrase == hom.term;
                if matched && !triggered_homonyms.iter().any(|h| h.id == hom.id) {
                    triggered_homonyms.push(hom.clone());
                }
            }
        }

        if !exact_only && !base_tokens.is_empty() {
            // 1. Acronym expansions (weight 0.85)
            for rule in &self.acronyms {
                if rule.status != LexiconEntryStatus::Approved {
                    continue;
                }
                let acr_low = rule.acronym.to_ascii_lowercase();
                if base_tokens.iter().any(|t| t == &acr_low) || normalized_phrase == acr_low {
                    let exp_low = rule.expansion.to_ascii_lowercase();
                    if seen_terms.insert(exp_low) {
                        expanded_terms.push(ExpandedTerm {
                            term: rule.expansion.clone(),
                            weight: WEIGHT_ACRONYM,
                            kind: ExpansionKind::AcronymExpansion {
                                source: rule.acronym.clone(),
                                glossary_term_id: rule.glossary_term_id.clone(),
                            },
                        });
                    }
                }
            }

            // 2. Synonym rings (weight 0.75)
            for ring in &self.synonym_rings {
                if ring.status != LexiconEntryStatus::Approved {
                    continue;
                }
                let matched_source = ring.terms.iter().find(|t| {
                    let low = t.to_ascii_lowercase();
                    base_tokens.iter().any(|bt| bt == &low)
                        || (low.contains(' ') && normalized_phrase.contains(&low))
                        || normalized_phrase == low
                });
                if let Some(src) = matched_source {
                    let canonical = ring.terms.first().cloned().unwrap_or_else(|| src.clone());
                    for sibling in &ring.terms {
                        let sib_low = sibling.to_ascii_lowercase();
                        if sib_low != src.to_ascii_lowercase() && seen_terms.insert(sib_low) {
                            expanded_terms.push(ExpandedTerm {
                                term: sibling.clone(),
                                weight: WEIGHT_SYNONYM,
                                kind: ExpansionKind::GlossarySynonym {
                                    source: src.clone(),
                                    canonical: canonical.clone(),
                                    glossary_term_id: ring.glossary_term_id.clone(),
                                },
                            });
                        }
                    }
                }
            }

            // 3. Ontology object-type key aliases (weight 0.70)
            for ka in &self.key_aliases {
                let alias_low = ka.alias.to_ascii_lowercase();
                let canon_low = ka.canonical_key.to_ascii_lowercase();
                if base_tokens.iter().any(|t| t == &alias_low) && seen_terms.insert(canon_low) {
                    expanded_terms.push(ExpandedTerm {
                        term: ka.canonical_key.clone(),
                        weight: WEIGHT_KEY_ALIAS,
                        kind: ExpansionKind::ObjectKeyAlias {
                            source: ka.alias.clone(),
                            canonical_key: ka.canonical_key.clone(),
                            object_type_id: ka.object_type_id.clone(),
                        },
                    });
                }
            }

            // 4. Ontology concept hierarchy (narrower 0.60, related 0.40)
            for onto in &self.ontology_expansions {
                let matched = onto.trigger_terms.iter().any(|trig| {
                    let low = trig.to_ascii_lowercase();
                    base_tokens.iter().any(|bt| bt == &low)
                        || (low.contains(' ') && normalized_phrase.contains(&low))
                        || normalized_phrase == low
                });
                if !matched {
                    continue;
                }
                for (narrow_term, narrow_name) in &onto.narrower_terms {
                    let low = narrow_term.to_ascii_lowercase();
                    if seen_terms.insert(low) {
                        expanded_terms.push(ExpandedTerm {
                            term: narrow_term.clone(),
                            weight: WEIGHT_ONTOLOGY_NARROWER,
                            kind: ExpansionKind::OntologyNarrower {
                                source_concept: onto.concept_name.clone(),
                                target_concept: narrow_name.clone(),
                            },
                        });
                    }
                }
                for (rel_term, rel_name) in &onto.related_terms {
                    let low = rel_term.to_ascii_lowercase();
                    if seen_terms.insert(low) {
                        expanded_terms.push(ExpandedTerm {
                            term: rel_term.clone(),
                            weight: WEIGHT_ONTOLOGY_RELATED,
                            kind: ExpansionKind::OntologyRelated {
                                source_concept: onto.concept_name.clone(),
                                target_concept: rel_name.clone(),
                            },
                        });
                    }
                }
            }
        }

        QueryUnderstanding {
            raw_query: raw_query.to_owned(),
            free_text,
            inline_filters,
            exact_only,
            expanded_terms,
            triggered_homonyms,
        }
    }
}

/// Maps a facet key + value to a clean, human-readable label.
pub fn humanize_facet_value(facet_key: &str, value: &str) -> String {
    match facet_key {
        "content_type" | "entity_type" => SearchContentType::parse(value)
            .map_or_else(|| title_case_slug(value), |ct| ct.label().to_owned()),
        "dq_band" => dq_band_label(value).to_owned(),
        "trust_badge" => match value {
            "certified" => "Certified / Approved".to_owned(),
            "authoritative_sor" => "Authoritative SoR".to_owned(),
            "cde" => "Critical Data Element (CDE)".to_owned(),
            "promoted_golden" => "Promoted Golden Source".to_owned(),
            "active_contract" => "Active ODCS Contract".to_owned(),
            "sla_certified" => "SLA Certified".to_owned(),
            "ai_assisted" => "AI-Assisted Draft".to_owned(),
            other => title_case_slug(other),
        },
        "policy_posture" => match value {
            "direct_access" => "Direct Read Access".to_owned(),
            "workflow_requestable" => "Discoverable · Request Access".to_owned(),
            "cls_masked" => "CLS-Masked Columns".to_owned(),
            "rls_filtered" => "RLS-Filtered Rows".to_owned(),
            "aggregate_safe" => "Aggregate-Safe Privacy".to_owned(),
            "obo_guarded" => "AI OBO Guarded".to_owned(),
            other => title_case_slug(other),
        },
        "additivity" => match value {
            "fully_additive" | "additive" => "Fully Additive".to_owned(),
            "semi_additive" => "Semi-Additive (Snapshot)".to_owned(),
            "non_additive" => "Non-Additive (Recompute)".to_owned(),
            other => title_case_slug(other),
        },
        "classification" => match value.trim().to_ascii_uppercase().as_str() {
            "PUBLIC" => "Public".to_owned(),
            "INTERNAL" => "Internal".to_owned(),
            "CONFIDENTIAL" => "Confidential".to_owned(),
            "RESTRICTED" => "Restricted".to_owned(),
            "HIGHLY_RESTRICTED" => "Highly Restricted".to_owned(),
            other => title_case_slug(&other.to_ascii_lowercase()),
        },
        "regulation" | "engine" | "storage_format" | "owner" | "steward" => value.to_owned(),
        _ => title_case_slug(value),
    }
}

fn title_case_slug(raw: &str) -> String {
    raw.split(['_', '-'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut w = first.to_uppercase().to_string();
                    w.push_str(chars.as_str());
                    w
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extracts all unique facet keys present in a `BTreeMap<String, Vec<String>>`.
pub fn merge_multi_facet_value(
    map: &mut BTreeMap<String, Vec<String>>,
    key: &str,
    value: impl Into<String>,
) {
    let val = value.into();
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return;
    }
    let entry = map.entry(key.to_owned()).or_default();
    if !entry.iter().any(|existing| existing == trimmed) {
        entry.push(trimmed.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexicon_expands_acronyms_synonyms_key_aliases_ontology_and_respects_exact_mode() {
        let mut lex = SearchLexicon::from_json(
            r#"{
              "synonym_rings": [
                { "id": "syn-eq", "terms": ["equity", "equities", "stock"] }
              ],
              "acronyms": [
                { "id": "acr-tca", "acronym": "TCA", "expansion": "Transaction Cost Analysis" }
              ],
              "homonyms": [
                {
                  "id": "hom-aum",
                  "term": "aum",
                  "display_label": "AUM",
                  "reason": "Perspective required",
                  "senses": [
                    { "id": "s1", "label": "Finance GAAP", "description": "Net", "filter_facet": "perspective", "filter_value": "finance" },
                    { "id": "s2", "label": "Marketing Gross", "description": "Gross", "filter_facet": "perspective", "filter_value": "marketing" }
                  ]
                }
              ]
            }"#,
        )
        .expect("parse lexicon");

        lex.harvest_glossary_term(
            "term-dv01-usd",
            "Dollar Value of One Basis Point (DV01)",
            "ig",
            &["PV01".to_owned(), "Interest Rate Sensitivity".to_owned()],
            &["DV01".to_owned(), "PV01".to_owned()],
        );
        lex.harvest_object_key_alias("portfolio_id", "fund_id", "urn:object:caspian:fund", "Fund");
        lex.harvest_ontology_concept(OntologyConceptExpansion {
            trigger_terms: vec!["portfolio risk".to_owned()],
            concept_id: "urn:concept:caspian:portfolio_risk".to_owned(),
            concept_name: "Institutional Portfolio Risk".to_owned(),
            narrower_terms: vec![("VaR99".to_owned(), "Ex-Ante VaR (99%)".to_owned())],
            related_terms: vec![("DV01".to_owned(), "DV01".to_owned())],
        });

        // 1. Glossary synonym + acronym expansion
        let u_pv01 = lex.understand_query("PV01", false);
        assert!(
            u_pv01
                .expanded_terms
                .iter()
                .any(|e| e.term.contains("DV01") && e.weight < WEIGHT_EXACT),
            "PV01 must expand to DV01 with lower weight than exact: {:?}",
            u_pv01.expanded_terms
        );

        // 2. Quoted exact phrase bypasses expansion & homonyms
        let u_quoted = lex.understand_query("\"aum\"", false);
        assert!(u_quoted.exact_only);
        assert!(u_quoted.triggered_homonyms.is_empty());
        assert_eq!(u_quoted.expanded_terms.len(), 1);

        // 3. Bare AUM triggers homonym disambiguation
        let u_aum = lex.understand_query("domain:gf AUM", false);
        assert_eq!(
            u_aum.inline_filters,
            vec![("domain_id".to_owned(), "gf".to_owned())]
        );
        assert_eq!(u_aum.triggered_homonyms.len(), 1);
        assert_eq!(u_aum.triggered_homonyms[0].senses.len(), 2);

        // 4. Key alias expansion
        let u_key = lex.understand_query("portfolio_id", false);
        assert!(
            u_key
                .expanded_terms
                .iter()
                .any(|e| e.term == "fund_id" && matches!(e.kind, ExpansionKind::ObjectKeyAlias { .. }))
        );

        // 5. Ontology hierarchy expansion
        let u_risk = lex.understand_query("portfolio risk", false);
        assert!(u_risk.expanded_terms.iter().any(|e| {
            e.term == "VaR99" && matches!(e.kind, ExpansionKind::OntologyNarrower { .. })
        }));
    }

    #[test]
    fn content_type_and_tab_group_round_trip() {
        for ct in SearchContentType::ALL {
            assert_eq!(SearchContentType::parse(ct.as_str()), Some(ct));
            assert!(SearchTabGroup::All.matches_content_type(ct));
            assert!(ct.tab_group().matches_content_type(ct));
        }
        assert_eq!(dq_score_to_band(Some(98)), "high_90_plus");
        assert_eq!(dq_score_to_band(Some(82)), "moderate_75_89");
        assert_eq!(dq_score_to_band(Some(64)), "attention_50_74");
        assert_eq!(dq_score_to_band(Some(35)), "critical_below_50");
        assert_eq!(dq_score_to_band(None), "unscored");
        assert_eq!(humanize_facet_value("classification", "HIGHLY_RESTRICTED"), "Highly Restricted");
        assert_eq!(canonicalize_compute_engine("DATABRICKS · DELTA"), Some("Databricks"));
        assert_eq!(canonicalize_compute_engine("POSTGRES"), Some("PostgreSQL"));
        assert_eq!(canonicalize_compute_engine("ICEBERG"), None);
        assert_eq!(canonicalize_storage_format("DATABRICKS · DELTA"), Some("Delta Lake"));
        assert_eq!(canonicalize_storage_format("ICEBERG"), Some("Apache Iceberg"));
        assert_eq!(canonicalize_storage_format("PARQUET"), Some("Parquet"));
    }
}
