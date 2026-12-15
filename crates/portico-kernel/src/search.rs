//! Zero-leak portal-wide hybrid search engine (`HybridSearchEngine`) with mandatory
//! Cedar + `QdrantAclFilter` pre-filtering, instant OBO revocation, zero-leak facet
//! aggregation, deterministic dense character 3-gram + sparse token Reciprocal Rank
//! Fusion (RRF), and automatic Qdrant `portico_portal_v1` collection schema derivation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock};

use portico_core::{
    ActionName, BOOST_AUTHORITATIVE_SOR, BOOST_CERTIFIED, BOOST_ONTOLOGY_DIRECT,
    BOOST_ONTOLOGY_HOP, CapabilityManifest, CedarEvaluator, DatasetId, DocumentAccessPosture,
    ExpandedTerm, ExpansionKind, HomonymSense, MatchReason, Principal, QdrantAclFilter,
    RevocationStore, RlsPredicate, RoleName, SearchContentType, SearchLexicon, SearchSort,
    SearchTabGroup, SliceId, dq_score_to_band, merge_multi_facet_value,
};

use crate::json_util::write_escaped_str;

/// Default Reciprocal Rank Fusion (RRF) smoothing constant (`k = 60.0`).
pub const DEFAULT_RRF_K: f64 = 60.0;

/// Canonical Qdrant collection name for the portal-wide hybrid search index.
pub const QDRANT_COLLECTION_NAME: &str = "portico_portal_v1";

const SPARSE_WEIGHT_ID: f64 = 4.0;
const SPARSE_WEIGHT_TITLE: f64 = 3.0;
const SPARSE_WEIGHT_KEYWORDS: f64 = 2.0;
const SPARSE_WEIGHT_BODY: f64 = 1.0;

// ---------------------------------------------------------------------------
// Domain ADTs
// ---------------------------------------------------------------------------

/// Extended metadata supporting multi-valued facets, two-tier Discovery vs. Read Access,
/// Data Quality scoring, Authoritative `SoR` boosts, and ontology/glossary anchoring.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchDocMetadata {
    /// Multi-valued facet attributes (e.g. `regulation`, `trust_badge`, `modality`, `ontology_concept`).
    pub multi_facets: BTreeMap<String, Vec<String>>,
    /// Optional Cedar action required for direct data read/query (Tier 2 Read Gate).
    /// When `None`, passing `required_action` (Tier 1 Discovery Gate) grants direct read access.
    pub data_access_action: Option<ActionName>,
    /// Optional Cedar dataset evaluated by the Tier 2 Read Gate (defaults to `doc.dataset`).
    pub data_access_dataset: Option<DatasetId>,
    /// Workflow definition ID launched when clicking "Request Access" on a discoverable-but-locked hit.
    pub request_access_workflow: Option<String>,
    /// Optional Data Quality score (`0..=100`) used for `dq_band` faceting and `DqScoreDesc` sorting.
    pub dq_score: Option<u8>,
    /// Whether this document is an Authoritative System of Record (`SoR`).
    pub is_authoritative_sor: bool,
    /// Whether this document is certified / approved.
    pub is_certified: bool,
    /// Linked ontology node IDs for graph proximity boosts and Knowledge Card navigation.
    pub ontology_node_ids: Vec<String>,
    /// Linked business glossary term IDs.
    pub glossary_term_ids: Vec<String>,
}

/// Indexed portal search document with mandatory Cedar ACL metadata and deep-link routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchDocument {
    /// Stable unique document identifier (e.g. `REQ-2041`).
    pub id: String,
    /// Owning vertical slice identifier.
    pub slice_id: SliceId,
    /// Indexed entity category (e.g. `access_request`, `dataset`).
    pub entity_type: String,
    /// User-visible document title.
    pub title: String,
    /// Full searchable body text.
    pub body: String,
    /// High-signal keywords, aliases, and domain identifiers.
    pub keywords: Vec<String>,
    /// Facet key/value payload attributes (e.g. `classification`, `status`, `entity_type`).
    pub facets: BTreeMap<String, String>,
    /// Principal tokens permitted by Qdrant ACL pre-filtering
    /// (e.g. `role:data_owner`, `Role::data_owner`, `user:alice`, `agent:sql-copilot`).
    pub allowed_principals: Vec<String>,
    /// Cedar action evaluated live during mandatory Tier-1 Discovery ACL pre-filtering.
    pub required_action: ActionName,
    /// Cedar dataset identifier evaluated live during mandatory Tier-1 Discovery ACL pre-filtering.
    pub dataset: DatasetId,
    /// Portal route opened when clicking this search hit.
    pub deep_link_route: String,
    /// Whether this result supports opening in the Quick-Peek slide-over drawer.
    pub drawer_supported: bool,
    /// Optional widget ID enabling one-click Pin-to-Workspace.
    pub pin_widget_id: Option<String>,
    /// Extended multi-facet, two-tier entitlement, DQ, `SoR`, and ontology metadata.
    pub metadata: SearchDocMetadata,
}

impl SearchDocument {
    /// Appends a single value to a multi-valued facet attribute.
    #[must_use]
    pub fn with_multi_facet(mut self, key: &str, value: impl Into<String>) -> Self {
        merge_multi_facet_value(&mut self.metadata.multi_facets, key, value);
        self
    }

    /// Appends multiple values to a multi-valued facet attribute.
    #[must_use]
    pub fn with_multi_facets<I, S>(mut self, key: &str, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for v in values {
            merge_multi_facet_value(&mut self.metadata.multi_facets, key, v);
        }
        self
    }

    /// Attaches a Tier-2 Cedar data-read gate so callers who pass Tier-1 discovery
    /// but fail data-read see a safe metadata card with a one-click Request Access workflow.
    #[must_use]
    pub fn with_data_access_gate(
        mut self,
        action: ActionName,
        dataset: Option<DatasetId>,
        workflow_def_id: impl Into<String>,
    ) -> Self {
        self.metadata.data_access_action = Some(action);
        self.metadata.data_access_dataset = dataset;
        self.metadata.request_access_workflow = Some(workflow_def_id.into());
        self
    }

    /// Sets the Data Quality score (`0..=100`).
    #[must_use]
    pub fn with_dq_score(mut self, score: u8) -> Self {
        self.metadata.dq_score = Some(score.min(100));
        self
    }

    /// Marks whether this document is an Authoritative System of Record (`SoR`).
    #[must_use]
    pub fn with_authoritative_sor(mut self, is_sor: bool) -> Self {
        self.metadata.is_authoritative_sor = is_sor;
        if is_sor {
            merge_multi_facet_value(&mut self.metadata.multi_facets, "trust_badge", "authoritative_sor");
        }
        self
    }

    /// Marks whether this document is certified / approved.
    #[must_use]
    pub fn with_certified(mut self, is_certified: bool) -> Self {
        self.metadata.is_certified = is_certified;
        if is_certified {
            merge_multi_facet_value(&mut self.metadata.multi_facets, "trust_badge", "certified");
        }
        self
    }

    /// Returns the canonical [`SearchContentType`] for this document.
    pub fn content_type(&self) -> SearchContentType {
        self.facets
            .get("content_type")
            .and_then(|v| SearchContentType::parse(v))
            .or_else(|| SearchContentType::parse(&self.entity_type))
            .unwrap_or(SearchContentType::Dataset)
    }
}

/// Portal hybrid search request with optional facet narrowing and result limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    /// Free-text search query (identifiers, keywords, or semantic terms).
    pub text: String,
    /// Exact-match facet filters (e.g. `entity_type -> "dataset"`).
    pub facet_filters: BTreeMap<String, String>,
    /// Maximum number of ranked hits to return.
    pub limit: usize,
}

/// Default maximum number of ranked hits returned by [`SearchQuery`].
pub const DEFAULT_SEARCH_LIMIT: usize = 20;

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            text: String::new(),
            facet_filters: BTreeMap::new(),
            limit: DEFAULT_SEARCH_LIMIT,
        }
    }
}

impl SearchQuery {
    /// Creates a new `SearchQuery` with the given text and default limit (`20`).
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    /// Returns a new `SearchQuery` with an additional facet filter applied.
    #[must_use]
    pub fn with_facet_filter(
        mut self,
        facet: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.facet_filters.insert(facet.into(), value.into());
        self
    }

    /// Returns a new `SearchQuery` with the specified maximum hit limit.
    #[must_use]
    pub fn with_limit(self, limit: usize) -> Self {
        Self { limit, ..self }
    }
}

/// Ranked hybrid search hit with dense, sparse, and Reciprocal Rank Fusion (RRF) scores.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// Matched accessible document.
    pub document: SearchDocument,
    /// Deterministic character 3-gram cosine similarity score (`0.0..=1.0`).
    pub dense_score: f64,
    /// Weighted exact token/identifier/prefix sparse score.
    pub sparse_score: f64,
    /// Reciprocal Rank Fusion score: `1.0 / (k + rank_dense) + 1.0 / (k + rank_sparse)`.
    pub rrf_score: f64,
}

/// Single value bucket in a zero-leak facet count breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacetBucket {
    /// Facet attribute value.
    pub value: String,
    /// Number of ACL-permitted documents carrying this value.
    pub count: usize,
}

/// Complete zero-leak hybrid search response.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResult {
    /// Echoed search query text.
    pub query: String,
    /// Total number of ACL-permitted documents accessible to this principal.
    pub total_accessible: usize,
    /// Ranked hybrid search hits truncated to `query.limit`.
    pub hits: Vec<SearchHit>,
    /// Facet buckets computed strictly after mandatory ACL pre-filtering.
    pub facet_counts: BTreeMap<String, Vec<FacetBucket>>,
    /// Deduplicated summary of `QdrantAclFilter` principal tokens and RLS predicates enforced.
    pub acl_filter_summary: Vec<String>,
}

/// Multi-valued disjunctive faceted search request powering Discover → `/search` & MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacetedSearchQuery {
    /// Raw user search text (may include quoted exact phrases or inline `key:val` shortcuts).
    pub text: String,
    /// Active top-level tab group (`All`, `DataAssets`, `ProductsContracts`, etc.).
    pub tab_group: SearchTabGroup,
    /// Disjunctive multi-select facet filters: OR within each facet key, AND across keys.
    pub facet_filters: BTreeMap<String, BTreeSet<String>>,
    /// When `true`, disables synonym, acronym, key-alias, and ontology query expansion.
    pub exact_only: bool,
    /// Result ordering mode.
    pub sort: SearchSort,
    /// Zero-based pagination offset.
    pub offset: usize,
    /// Maximum hits returned per page.
    pub limit: usize,
}

impl Default for FacetedSearchQuery {
    fn default() -> Self {
        Self {
            text: String::new(),
            tab_group: SearchTabGroup::All,
            facet_filters: BTreeMap::new(),
            exact_only: false,
            sort: SearchSort::Relevance,
            offset: 0,
            limit: DEFAULT_SEARCH_LIMIT,
        }
    }
}

impl FacetedSearchQuery {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_tab(mut self, tab: SearchTabGroup) -> Self {
        self.tab_group = tab;
        self
    }

    #[must_use]
    pub fn with_facet_value(
        mut self,
        facet: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        let val = value.into();
        if !val.trim().is_empty() {
            self.facet_filters
                .entry(facet.into())
                .or_default()
                .insert(val);
        }
        self
    }

    #[must_use]
    pub fn with_exact_only(mut self, exact_only: bool) -> Self {
        self.exact_only = exact_only;
        self
    }

    #[must_use]
    pub fn with_sort(mut self, sort: SearchSort) -> Self {
        self.sort = sort;
        self
    }

    #[must_use]
    pub fn with_pagination(mut self, offset: usize, limit: usize) -> Self {
        self.offset = offset;
        self.limit = limit.max(1);
        self
    }
}

/// One zero-leak disambiguation sense pill returned when a homonym or ambiguous concept triggers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisambiguationSenseCount {
    pub sense: HomonymSense,
    pub accessible_count: usize,
}

/// Blended-results homonym / perspective disambiguation banner payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisambiguationPrompt {
    pub homonym_id: String,
    pub term: String,
    pub display_label: String,
    pub reason: String,
    pub senses: Vec<DisambiguationSenseCount>,
}

/// Ranked faceted search hit with two-tier access posture, boosted score, and explainable reasons.
#[derive(Debug, Clone, PartialEq)]
pub struct FacetedSearchHit {
    pub document: SearchDocument,
    pub dense_score: f64,
    pub sparse_score: f64,
    pub rrf_score: f64,
    pub final_score: f64,
    pub access_posture: DocumentAccessPosture,
    pub match_reasons: Vec<MatchReason>,
}

/// Complete zero-leak faceted search response powering `/search`, `Cmd+K`, and MCP.
#[derive(Debug, Clone, PartialEq)]
pub struct FacetedSearchResult {
    pub query: String,
    pub free_text: String,
    pub exact_only: bool,
    pub total_accessible: usize,
    pub total_matched: usize,
    pub offset: usize,
    pub limit: usize,
    pub hits: Vec<FacetedSearchHit>,
    pub facet_counts: BTreeMap<String, Vec<FacetBucket>>,
    pub tab_counts: BTreeMap<SearchTabGroup, usize>,
    pub applied_expansions: Vec<ExpandedTerm>,
    pub inline_filters_parsed: Vec<(String, String)>,
    pub disambiguation: Option<DisambiguationPrompt>,
    pub acl_filter_summary: Vec<String>,
}

// ---------------------------------------------------------------------------
// Pluggable SearchBackend & Thread-Safe InMemorySearchBackend
// ---------------------------------------------------------------------------

/// Pluggable search storage backend (e.g. Qdrant client or `InMemorySearchBackend`).
pub trait SearchBackend: Send + Sync {
    /// Inserts or replaces a document keyed by `doc.id`.
    fn upsert(&self, doc: SearchDocument);

    /// Deletes a document by `id`, returning `true` if a document was removed.
    fn delete(&self, id: &str) -> bool;

    /// Returns a snapshot of all indexed documents in deterministic ID order.
    fn all_documents(&self) -> Vec<SearchDocument>;
}

/// Thread-safe in-memory `SearchBackend` backed by `Arc<RwLock<BTreeMap<String, SearchDocument>>>`.
#[derive(Debug, Clone, Default)]
pub struct InMemorySearchBackend {
    documents: Arc<RwLock<BTreeMap<String, SearchDocument>>>,
}

impl InMemorySearchBackend {
    /// Creates an empty in-memory search backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of documents currently indexed.
    pub fn len(&self) -> usize {
        self.documents
            .read()
            .expect("InMemorySearchBackend RwLock poisoned")
            .len()
    }

    /// Returns `true` if no documents are currently indexed.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SearchBackend for InMemorySearchBackend {
    fn upsert(&self, doc: SearchDocument) {
        self.documents
            .write()
            .expect("InMemorySearchBackend RwLock poisoned")
            .insert(doc.id.clone(), doc);
    }

    fn delete(&self, id: &str) -> bool {
        self.documents
            .write()
            .expect("InMemorySearchBackend RwLock poisoned")
            .remove(id)
            .is_some()
    }

    fn all_documents(&self) -> Vec<SearchDocument> {
        self.documents
            .read()
            .expect("InMemorySearchBackend RwLock poisoned")
            .values()
            .cloned()
            .collect()
    }
}

// ---------------------------------------------------------------------------
// HybridSearchEngine
// ---------------------------------------------------------------------------

/// Zero-leak hybrid dense + sparse search engine enforcing live Cedar OBO policies,
/// `QdrantAclFilter` pre-filtering, and instant `RevocationStore` checks.
#[derive(Clone)]
pub struct HybridSearchEngine {
    backend: Arc<dyn SearchBackend>,
    rrf_k: f64,
}

impl Default for HybridSearchEngine {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl fmt::Debug for HybridSearchEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSearchEngine")
            .field("rrf_k", &self.rrf_k)
            .finish_non_exhaustive()
    }
}

impl HybridSearchEngine {
    /// Creates a `HybridSearchEngine` backed by the provided `SearchBackend` with `rrf_k = 60.0`.
    pub fn new(backend: Arc<dyn SearchBackend>) -> Self {
        Self {
            backend,
            rrf_k: DEFAULT_RRF_K,
        }
    }

    /// Creates a `HybridSearchEngine` backed by a fresh `InMemorySearchBackend`.
    pub fn in_memory() -> Self {
        Self::new(Arc::new(InMemorySearchBackend::new()))
    }

    /// Returns a new `HybridSearchEngine` configured with a custom positive finite RRF `k`.
    /// Non-positive or non-finite values fall back to `DEFAULT_RRF_K`.
    #[must_use]
    pub fn with_rrf_k(self, rrf_k: f64) -> Self {
        let valid_k = if rrf_k.is_finite() && rrf_k > 0.0 {
            rrf_k
        } else {
            DEFAULT_RRF_K
        };
        Self {
            backend: self.backend,
            rrf_k: valid_k,
        }
    }

    /// Returns the configured Reciprocal Rank Fusion smoothing constant `k`.
    pub fn rrf_k(&self) -> f64 {
        self.rrf_k
    }

    /// Returns a reference to the underlying `SearchBackend`.
    pub fn backend(&self) -> &Arc<dyn SearchBackend> {
        &self.backend
    }

    /// Inserts or replaces a document in the search backend.
    pub fn upsert(&self, doc: SearchDocument) {
        self.backend.upsert(doc);
    }

    /// Deletes a document by `id` from the search backend.
    pub fn delete(&self, id: &str) -> bool {
        self.backend.delete(id)
    }

    /// Derives the canonical Qdrant `portico_portal_v1` collection configuration JSON directly
    /// from vertical-slice capability manifests.
    ///
    /// Includes named `dense` and `sparse` vectors, the mandatory `allowed_principals`
    /// keyword payload index, core routing/ACL payload indexes, and every facet declared
    /// in each slice's `search.facets`.
    pub fn qdrant_collection_schema_json(manifests: &[CapabilityManifest]) -> String {
        let payload_indexes: BTreeMap<String, String> = [
            ("acl_action".to_owned(), "keyword".to_owned()),
            ("allowed_principals".to_owned(), "keyword".to_owned()),
            ("classification".to_owned(), "keyword".to_owned()),
            ("content_type".to_owned(), "keyword".to_owned()),
            ("domain_id".to_owned(), "keyword".to_owned()),
            ("dq_band".to_owned(), "keyword".to_owned()),
            ("dq_score".to_owned(), "integer".to_owned()),
            ("engine".to_owned(), "keyword".to_owned()),
            ("entity_type".to_owned(), "keyword".to_owned()),
            ("is_authoritative_sor".to_owned(), "bool".to_owned()),
            ("is_certified".to_owned(), "bool".to_owned()),
            ("modality".to_owned(), "keyword".to_owned()),
            ("ontology_concept".to_owned(), "keyword".to_owned()),
            ("perspective".to_owned(), "keyword".to_owned()),
            ("regulation".to_owned(), "keyword".to_owned()),
            ("slice_id".to_owned(), "keyword".to_owned()),
            ("storage_format".to_owned(), "keyword".to_owned()),
            ("sub_domain_id".to_owned(), "keyword".to_owned()),
        ]
        .into_iter()
        .chain(
            manifests
                .iter()
                .filter_map(|manifest| manifest.search.as_ref())
                .flat_map(|spec| spec.facets.iter())
                .filter(|facet| !facet.name.trim().is_empty() && facet.name != "allowed_principals")
                .map(|facet| {
                    let schema_type = if facet.facet_type.trim().is_empty() {
                        "keyword".to_owned()
                    } else {
                        facet.facet_type.clone()
                    };
                    (facet.name.clone(), schema_type)
                }),
        )
        .collect();

        let entity_entries: Vec<(&SliceId, &portico_core::SearchSpec)> = manifests
            .iter()
            .filter_map(|manifest| manifest.search.as_ref().map(|spec| (&manifest.id, spec)))
            .collect();

        let mut out = String::from("{\"collection\":");
        write_escaped_str(&mut out, QDRANT_COLLECTION_NAME);
        out.push_str(
            ",\"vectors\":{\"dense\":{\"size\":384,\"distance\":\"Cosine\"}},\
             \"sparse_vectors\":{\"sparse\":{\"modifier\":\"idf\"}},\
             \"payload_indexes\":{",
        );

        for (idx, (field, schema_type)) in payload_indexes.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_escaped_str(&mut out, field);
            out.push_str(":{\"type\":");
            write_escaped_str(&mut out, schema_type);
            if field == "allowed_principals" {
                out.push_str(",\"is_tenant\":true");
            }
            out.push('}');
        }

        out.push_str("},\"entity_types\":[");
        for (idx, (slice_id, spec)) in entity_entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"slice_id\":");
            write_escaped_str(&mut out, slice_id.as_str());
            out.push_str(",\"entity_type\":");
            write_escaped_str(&mut out, &spec.entity_type);
            out.push_str(",\"display_name\":");
            write_escaped_str(&mut out, &spec.display_name);
            out.push_str(",\"acl_action\":");
            write_escaped_str(&mut out, spec.acl_action.as_str());
            out.push_str(",\"kafka_topic\":");
            write_escaped_str(&mut out, spec.kafka_topic.as_str());
            out.push_str(",\"deep_link_route\":");
            write_escaped_str(&mut out, spec.deep_link_route.as_str());
            out.push_str(",\"drawer_supported\":");
            out.push_str(if spec.drawer_supported { "true" } else { "false" });
            out.push('}');
        }
        out.push_str("]}");
        out
    }

    /// Executes a zero-leak hybrid search for `principal`:
    /// 1. **Instant Revocation**: immediately returns empty hits and facets if the OBO
    ///    delegation or policy epoch is revoked.
    /// 2. **Mandatory ACL Pre-Filtering**: filters documents using both live Cedar
    ///    evaluation (enforcing Subject ∩ Agent OBO least privilege) and the derived
    ///    `QdrantAclFilter` (`allowed_principals` + `rls_must`).
    /// 3. **Zero-Leak Facets**: aggregates facet counts exclusively over ACL-permitted docs.
    /// 4. **Hybrid Scoring + RRF Fusion**: combines deterministic character 3-gram cosine
    ///    similarity (dense) with weighted identifier/token/prefix matching (sparse) via RRF.
    pub fn search(
        &self,
        query: &SearchQuery,
        principal: &Principal,
        subject_roles: &[RoleName],
        agent_roles: &[RoleName],
        evaluator: &CedarEvaluator,
        revocations: &RevocationStore,
    ) -> SearchResult {
        // Step 1: Instant Revocation gate.
        if let RevocationGate::Revoked = check_revocation(principal, revocations) {
            return SearchResult {
                query: query.text.clone(),
                total_accessible: 0,
                hits: Vec::new(),
                facet_counts: BTreeMap::new(),
                acl_filter_summary: Vec::new(),
            };
        }

        // Step 2: Zero-leak mandatory ACL pre-filtering (live Cedar + QdrantAclFilter).
        let authorized: Vec<(SearchDocument, QdrantAclFilter)> = self
            .backend
            .all_documents()
            .into_iter()
            .filter_map(|doc| {
                let filter =
                    authorize_document(&doc, principal, subject_roles, agent_roles, evaluator)?;
                Some((doc, filter))
            })
            .collect();

        let acl_filter_summary: Vec<String> = authorized
            .iter()
            .flat_map(|(_, filter)| summarize_acl_filter(filter))
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();

        let accessible_docs: Vec<&SearchDocument> =
            authorized.iter().map(|(doc, _)| doc).collect();
        let total_accessible = accessible_docs.len();

        // Step 3: Zero-leak facet counts computed strictly over ACL-permitted docs.
        let facet_counts = compute_facet_counts(&accessible_docs, &query.facet_filters);

        // Apply active facet filters before hybrid scoring.
        let facet_matched: Vec<&SearchDocument> = accessible_docs
            .into_iter()
            .filter(|doc| matches_facet_filters(doc, &query.facet_filters, None))
            .collect();

        // Step 4: Hybrid dense + sparse scoring and Reciprocal Rank Fusion (RRF).
        let hits = rank_and_fuse(&facet_matched, &query.text, self.rrf_k, query.limit);

        SearchResult {
            query: query.text.clone(),
            total_accessible,
            hits,
            facet_counts,
            acl_filter_summary,
        }
    }

    /// Executes a zero-leak multi-faceted hybrid search with two-tier Discovery vs. Read Access,
    /// disjunctive OR-within-facet / AND-across-facet filtering, runtime linguistic expansion
    /// (synonyms, acronyms, key aliases, ontology concepts), blended homonym disambiguation,
    /// calibrated SoR/certified/ontology boosts, sorting, and pagination.
    #[allow(clippy::too_many_arguments)]
    pub fn search_faceted(
        &self,
        query: &FacetedSearchQuery,
        principal: &Principal,
        subject_roles: &[RoleName],
        agent_roles: &[RoleName],
        evaluator: &CedarEvaluator,
        revocations: &RevocationStore,
        lexicon: Option<&SearchLexicon>,
    ) -> FacetedSearchResult {
        // Step 1: Instant OBO revocation gate (zero-leak).
        if let RevocationGate::Revoked = check_revocation(principal, revocations) {
            return FacetedSearchResult {
                query: query.text.clone(),
                free_text: query.text.clone(),
                exact_only: query.exact_only,
                total_accessible: 0,
                total_matched: 0,
                offset: query.offset,
                limit: query.limit,
                hits: Vec::new(),
                facet_counts: BTreeMap::new(),
                tab_counts: BTreeMap::new(),
                applied_expansions: Vec::new(),
                inline_filters_parsed: Vec::new(),
                disambiguation: None,
                acl_filter_summary: Vec::new(),
            };
        }

        // Step 2: Mandatory Tier-1 Discovery ACL pre-filtering + Tier-2 Read Gate evaluation.
        let authorized: Vec<AuthorizedSearchDoc> = self
            .backend
            .all_documents()
            .into_iter()
            .filter_map(|doc| {
                let filter =
                    authorize_document(&doc, principal, subject_roles, agent_roles, evaluator)?;
                let posture = evaluate_read_posture(
                    &doc,
                    &filter,
                    principal,
                    subject_roles,
                    agent_roles,
                    evaluator,
                );
                Some(AuthorizedSearchDoc {
                    doc,
                    filter,
                    posture,
                })
            })
            .collect();

        let acl_filter_summary: Vec<String> = authorized
            .iter()
            .flat_map(|item| summarize_acl_filter(&item.filter))
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();
        let total_accessible = authorized.len();

        // Step 3: Linguistic & Ontology Query Understanding (inline filters + weighted expansions).
        let default_lexicon = SearchLexicon::default();
        let active_lexicon = lexicon.unwrap_or(&default_lexicon);
        let understanding = active_lexicon.understand_query(&query.text, query.exact_only);

        let mut effective_filters = query.facet_filters.clone();
        for (k, v) in &understanding.inline_filters {
            effective_filters
                .entry(k.clone())
                .or_default()
                .insert(v.clone());
        }

        let has_text_query = !understanding.free_text.trim().is_empty();
        let query_trigrams = build_trigram_vector(&understanding.free_text);

        // Score all accessible docs against text query ONCE so facets & homonyms reflect query matches.
        let text_matched: Vec<TextMatchedDoc<'_>> = authorized
            .iter()
            .filter_map(|item| {
                if !has_text_query {
                    return Some(TextMatchedDoc {
                        item,
                        dense_score: 0.0,
                        sparse_score: 0.0,
                        match_reasons: if item.doc.metadata.is_authoritative_sor {
                            vec![MatchReason::AuthoritativeSoR]
                        } else {
                            Vec::new()
                        },
                        matched_via_ontology_hop: false,
                        matched_direct_ontology: false,
                    });
                }
                let (sparse_score, mut match_reasons, onto_hop, onto_direct) =
                    compute_expanded_sparse_score(&understanding.expanded_terms, &item.doc);
                let dense_score = compute_dense_score(&query_trigrams, &item.doc);
                if sparse_score <= 0.0 && dense_score < 0.14 {
                    return None;
                }
                if item.doc.metadata.is_authoritative_sor {
                    match_reasons.push(MatchReason::AuthoritativeSoR);
                }
                Some(TextMatchedDoc {
                    item,
                    dense_score,
                    sparse_score,
                    match_reasons,
                    matched_via_ontology_hop: onto_hop,
                    matched_direct_ontology: onto_direct,
                })
            })
            .collect();

        // Step 4a: Zero-leak Tab Group counts (with all active facet filters applied).
        let mut tab_counts: BTreeMap<SearchTabGroup, usize> = BTreeMap::new();
        for tab in SearchTabGroup::ALL {
            let count = text_matched
                .iter()
                .filter(|tm| {
                    tab.matches_content_type(tm.item.doc.content_type())
                        && matches_disjunctive_filters(tm.item, &effective_filters, None)
                })
                .count();
            tab_counts.insert(tab, count);
        }

        // Narrow text-matched pool to the active tab group for facet counts & results.
        let tab_pool: Vec<&TextMatchedDoc<'_>> = text_matched
            .iter()
            .filter(|tm| query.tab_group.matches_content_type(tm.item.doc.content_type()))
            .collect();

        // Step 4b: Zero-leak disjunctive facet counts (OR within facet, AND across all OTHER facets).
        let facet_counts = compute_disjunctive_facet_counts(&tab_pool, &effective_filters);

        // Step 4c: Zero-leak blended-results homonym disambiguation prompt.
        let disambiguation = build_zero_leak_disambiguation(
            &understanding.triggered_homonyms,
            &tab_pool,
            &effective_filters,
        );

        // Step 5: Apply all active facet filters, compute RRF + governance/ontology boost, sort & paginate.
        let filtered_candidates: Vec<&TextMatchedDoc<'_>> = tab_pool
            .into_iter()
            .filter(|tm| matches_disjunctive_filters(tm.item, &effective_filters, None))
            .collect();

        let total_matched = filtered_candidates.len();
        let hits = rank_sort_and_paginate_faceted(
            &filtered_candidates,
            has_text_query,
            self.rrf_k,
            query.sort,
            query.offset,
            query.limit,
        );

        let applied_expansions: Vec<ExpandedTerm> = understanding
            .expanded_terms
            .into_iter()
            .filter(|e| !matches!(e.kind, ExpansionKind::Exact))
            .collect();

        FacetedSearchResult {
            query: query.text.clone(),
            free_text: understanding.free_text,
            exact_only: understanding.exact_only,
            total_accessible,
            total_matched,
            offset: query.offset,
            limit: query.limit,
            hits,
            facet_counts,
            tab_counts,
            applied_expansions,
            inline_filters_parsed: understanding.inline_filters,
            disambiguation,
            acl_filter_summary,
        }
    }
}

// ---------------------------------------------------------------------------
// Internal Pure Functional Pipeline Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevocationGate {
    Active,
    Revoked,
}

fn check_revocation(principal: &Principal, revocations: &RevocationStore) -> RevocationGate {
    let epoch = revocations.current_epoch();
    match revocations.check(epoch, principal.delegation_id()) {
        Ok(()) => RevocationGate::Active,
        Err(_) => RevocationGate::Revoked,
    }
}

fn authorize_document(
    doc: &SearchDocument,
    principal: &Principal,
    subject_roles: &[RoleName],
    agent_roles: &[RoleName],
    evaluator: &CedarEvaluator,
) -> Option<QdrantAclFilter> {
    let authz = evaluator.evaluate(
        principal,
        subject_roles,
        agent_roles,
        &doc.required_action,
        &doc.dataset,
        &[],
        false,
    );
    if !authz.allowed {
        return None;
    }

    let filter = authz.to_qdrant_acl_filter();
    matches_qdrant_acl_filter(doc, &filter).then_some(filter)
}

fn canonicalize_principal_token(token: &str) -> String {
    let trimmed = token.trim();
    if let Some((kind, id)) = trimmed.split_once("::") {
        format!("{}:{id}", kind.to_ascii_lowercase())
    } else if let Some((kind, id)) = trimmed.split_once(':') {
        format!("{}:{id}", kind.to_ascii_lowercase())
    } else {
        trimmed.to_owned()
    }
}

fn matches_qdrant_acl_filter(doc: &SearchDocument, filter: &QdrantAclFilter) -> bool {
    if !filter.required_action.matches_action(&doc.required_action) {
        return false;
    }
    if filter.allowed_principals.is_empty() || doc.allowed_principals.is_empty() {
        return false;
    }

    let filter_tokens: BTreeSet<String> = filter
        .allowed_principals
        .iter()
        .map(|tok| canonicalize_principal_token(tok))
        .collect();

    let principal_matched = doc
        .allowed_principals
        .iter()
        .any(|doc_tok| filter_tokens.contains(&canonicalize_principal_token(doc_tok)));

    principal_matched
        && filter
            .rls_must
            .iter()
            .all(|pred| matches_rls_predicate(doc, pred))
}

fn matches_rls_predicate(doc: &SearchDocument, pred: &RlsPredicate) -> bool {
    match pred {
        RlsPredicate::Eq { field, value } => {
            doc_facet_value(doc, field).is_some_and(|actual| actual == value)
        }
        RlsPredicate::InList { field, values } => {
            doc_facet_value(doc, field).is_some_and(|actual| values.iter().any(|v| v == actual))
        }
    }
}

fn summarize_acl_filter(filter: &QdrantAclFilter) -> Vec<String> {
    filter
        .allowed_principals
        .iter()
        .cloned()
        .chain(filter.rls_must.iter().map(|pred| match pred {
            RlsPredicate::Eq { field, value } => format!("rls:{field}={value}"),
            RlsPredicate::InList { field, values } => {
                format!("rls:{field} in [{}]", values.join(","))
            }
        }))
        .collect()
}

fn doc_facet_value<'a>(doc: &'a SearchDocument, key: &str) -> Option<&'a str> {
    doc.facets.get(key).map(String::as_str).or_else(|| match key {
        "entity_type" => Some(doc.entity_type.as_str()),
        "slice_id" => Some(doc.slice_id.as_str()),
        _ => None,
    })
}

fn matches_facet_filters(
    doc: &SearchDocument,
    filters: &BTreeMap<String, String>,
    exclude_facet: Option<&str>,
) -> bool {
    filters
        .iter()
        .filter(|(key, _)| exclude_facet.is_none_or(|excluded| excluded != key.as_str()))
        .all(|(key, expected)| doc_facet_value(doc, key) == Some(expected.as_str()))
}

fn compute_facet_counts(
    accessible_docs: &[&SearchDocument],
    active_filters: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<FacetBucket>> {
    let facet_keys: BTreeSet<&str> = accessible_docs
        .iter()
        .flat_map(|doc| doc.facets.keys().map(String::as_str))
        .chain(active_filters.keys().map(String::as_str))
        .collect();

    facet_keys
        .into_iter()
        .filter_map(|facet_key| {
            let counts: BTreeMap<&str, usize> = accessible_docs
                .iter()
                .filter(|doc| matches_facet_filters(doc, active_filters, Some(facet_key)))
                .filter_map(|doc| doc_facet_value(doc, facet_key))
                .fold(BTreeMap::new(), |mut acc, value| {
                    *acc.entry(value).or_insert(0) += 1;
                    acc
                });

            if counts.is_empty() {
                return None;
            }

            let mut buckets: Vec<FacetBucket> = counts
                .into_iter()
                .map(|(value, count)| FacetBucket {
                    value: value.to_owned(),
                    count,
                })
                .collect();
            buckets.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
            Some((facet_key.to_owned(), buckets))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Hybrid Dense (3-Gram Cosine) + Sparse (Weighted Token/Prefix) + RRF Fusion
// ---------------------------------------------------------------------------

struct ScoredDoc<'a> {
    doc: &'a SearchDocument,
    dense_score: f64,
    sparse_score: f64,
}

fn rank_and_fuse(
    docs: &[&SearchDocument],
    query_text: &str,
    rrf_k: f64,
    limit: usize,
) -> Vec<SearchHit> {
    if limit == 0 || docs.is_empty() {
        return Vec::new();
    }

    if query_text.trim().is_empty() {
        let mut sorted: Vec<&SearchDocument> = docs.to_vec();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        return sorted
            .into_iter()
            .take(limit)
            .map(|doc| SearchHit {
                document: doc.clone(),
                dense_score: 0.0,
                sparse_score: 0.0,
                rrf_score: 0.0,
            })
            .collect();
    }

    let query_tokens = tokenize_query(query_text);
    let query_trigrams = build_trigram_vector(query_text);

    let candidates: Vec<ScoredDoc<'_>> = docs
        .iter()
        .filter_map(|&doc| {
            let sparse_score = compute_sparse_score(&query_tokens, doc);
            let dense_score = compute_dense_score(&query_trigrams, doc);
            (sparse_score > 0.0 || dense_score > 0.0).then_some(ScoredDoc {
                doc,
                dense_score,
                sparse_score,
            })
        })
        .collect();

    if candidates.is_empty() {
        return Vec::new();
    }

    let dense_ranks = assign_ranks(&candidates, |c| c.dense_score);
    let sparse_ranks = assign_ranks(&candidates, |c| c.sparse_score);

    let mut hits: Vec<SearchHit> = candidates
        .into_iter()
        .map(|cand| {
            let dense_rrf = dense_ranks
                .get(cand.doc.id.as_str())
                .map_or(0.0, |&rank| 1.0 / (rrf_k + usize_to_f64(rank)));
            let sparse_rrf = sparse_ranks
                .get(cand.doc.id.as_str())
                .map_or(0.0, |&rank| 1.0 / (rrf_k + usize_to_f64(rank)));

            SearchHit {
                document: cand.doc.clone(),
                dense_score: cand.dense_score,
                sparse_score: cand.sparse_score,
                rrf_score: dense_rrf + sparse_rrf,
            }
        })
        .collect();

    hits.sort_by(|a, b| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| a.document.id.cmp(&b.document.id))
    });
    hits.truncate(limit);
    hits
}

fn assign_ranks<'a, F>(candidates: &[ScoredDoc<'a>], score_of: F) -> BTreeMap<&'a str, usize>
where
    F: Fn(&ScoredDoc<'a>) -> f64,
{
    let mut ranked: Vec<(&'a str, f64)> = candidates
        .iter()
        .filter_map(|cand| {
            let score = score_of(cand);
            (score > 0.0).then_some((cand.doc.id.as_str(), score))
        })
        .collect();

    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    ranked
        .into_iter()
        .enumerate()
        .map(|(idx, (id, _))| (id, idx + 1))
        .collect()
}

fn tokenize_query(text: &str) -> Vec<String> {
    text.split_whitespace()
        .map(|raw| {
            raw.trim_matches(|ch: char| !ch.is_alphanumeric())
                .to_ascii_lowercase()
        })
        .filter(|tok| !tok.is_empty())
        .collect()
}

fn tokenize_field(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for raw in text.split_whitespace() {
        let cleaned = raw
            .trim_matches(|ch: char| !ch.is_alphanumeric())
            .to_ascii_lowercase();
        if cleaned.is_empty() {
            continue;
        }
        let has_separators = cleaned.contains(['-', '_', '.', '/', ':']);
        if has_separators {
            for part in cleaned
                .split(['-', '_', '.', '/', ':'])
                .filter(|p| !p.is_empty())
            {
                tokens.push(part.to_owned());
            }
        }
        tokens.push(cleaned);
    }
    tokens
}

fn field_token_match_score(query_token: &str, field_tokens: &[String]) -> f64 {
    field_tokens
        .iter()
        .map(|doc_tok| {
            if doc_tok == query_token {
                1.0
            } else if query_token.len() >= 2 && doc_tok.starts_with(query_token) {
                0.5 * (usize_to_f64(query_token.len()) / usize_to_f64(doc_tok.len()))
            } else {
                0.0
            }
        })
        .fold(0.0_f64, f64::max)
}

fn compute_sparse_score(query_tokens: &[String], doc: &SearchDocument) -> f64 {
    if query_tokens.is_empty() {
        return 0.0;
    }

    let id_tokens = tokenize_field(&doc.id);
    let title_tokens = tokenize_field(&doc.title);
    let keyword_tokens: Vec<String> = doc
        .keywords
        .iter()
        .flat_map(|kw| tokenize_field(kw))
        .collect();
    let body_tokens = tokenize_field(&doc.body);

    let total: f64 = query_tokens
        .iter()
        .map(|q_tok| {
            let id_score = field_token_match_score(q_tok, &id_tokens) * SPARSE_WEIGHT_ID;
            let title_score = field_token_match_score(q_tok, &title_tokens) * SPARSE_WEIGHT_TITLE;
            let kw_score =
                field_token_match_score(q_tok, &keyword_tokens) * SPARSE_WEIGHT_KEYWORDS;
            let body_score = field_token_match_score(q_tok, &body_tokens) * SPARSE_WEIGHT_BODY;
            id_score + title_score + kw_score + body_score
        })
        .sum();

    total / usize_to_f64(query_tokens.len())
}

fn extract_normalized_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn build_trigram_vector(text: &str) -> BTreeMap<[char; 3], f64> {
    extract_normalized_words(text)
        .into_iter()
        .fold(BTreeMap::new(), |mut acc, word| {
            let chars: Vec<char> = word.chars().collect();
            match chars.len() {
                0 => {}
                1 => {
                    *acc.entry([' ', chars[0], ' ']).or_insert(0.0) += 1.0;
                }
                2 => {
                    *acc.entry([' ', chars[0], chars[1]]).or_insert(0.0) += 1.0;
                }
                _ => {
                    for window in chars.windows(3) {
                        *acc.entry([window[0], window[1], window[2]]).or_insert(0.0) += 1.0;
                    }
                }
            }
            acc
        })
}

fn compute_dense_score(query_vec: &BTreeMap<[char; 3], f64>, doc: &SearchDocument) -> f64 {
    if query_vec.is_empty() {
        return 0.0;
    }

    let doc_text = format!(
        "{} {} {} {}",
        doc.id,
        doc.title,
        doc.keywords.join(" "),
        doc.body
    );
    let doc_vec = build_trigram_vector(&doc_text);
    if doc_vec.is_empty() {
        return 0.0;
    }

    let dot: f64 = query_vec
        .iter()
        .filter_map(|(gram, &q_weight)| doc_vec.get(gram).map(|&d_weight| q_weight * d_weight))
        .sum();
    if dot <= 0.0 {
        return 0.0;
    }

    let q_norm = query_vec.values().map(|v| v * v).sum::<f64>().sqrt();
    let d_norm = doc_vec.values().map(|v| v * v).sum::<f64>().sqrt();
    if q_norm == 0.0 || d_norm == 0.0 {
        return 0.0;
    }

    (dot / (q_norm * d_norm)).clamp(0.0, 1.0)
}

fn usize_to_f64(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

// ---------------------------------------------------------------------------
// Faceted Multi-Value Pipeline, Two-Tier Read Gate & Expanded RRF Helpers
// ---------------------------------------------------------------------------

struct AuthorizedSearchDoc {
    doc: SearchDocument,
    filter: QdrantAclFilter,
    posture: DocumentAccessPosture,
}

struct TextMatchedDoc<'a> {
    item: &'a AuthorizedSearchDoc,
    dense_score: f64,
    sparse_score: f64,
    match_reasons: Vec<MatchReason>,
    matched_via_ontology_hop: bool,
    matched_direct_ontology: bool,
}

fn evaluate_read_posture(
    doc: &SearchDocument,
    discovery_filter: &QdrantAclFilter,
    principal: &Principal,
    subject_roles: &[RoleName],
    agent_roles: &[RoleName],
    evaluator: &CedarEvaluator,
) -> DocumentAccessPosture {
    let aggregate_safe = doc
        .facets
        .get("cls_policy")
        .is_some_and(|v| v == "aggregate_safe");

    if let Some(ref read_action) = doc.metadata.data_access_action {
        let read_dataset = doc
            .metadata
            .data_access_dataset
            .as_ref()
            .unwrap_or(&doc.dataset);
        let authz = evaluator.evaluate(
            principal,
            subject_roles,
            agent_roles,
            read_action,
            read_dataset,
            &[],
            false,
        );
        if authz.allowed {
            let read_filter = authz.to_qdrant_acl_filter();
            DocumentAccessPosture::DirectRead {
                cls_masked: !authz.cls.dropped_columns.is_empty()
                    || doc.facets.get("cls_masked").is_some_and(|v| v == "true"),
                rls_filtered: !read_filter.rls_must.is_empty()
                    || !discovery_filter.rls_must.is_empty(),
                aggregate_safe,
            }
        } else {
            DocumentAccessPosture::DiscoverableRequestAccess {
                workflow_def_id: doc
                    .metadata
                    .request_access_workflow
                    .clone()
                    .unwrap_or_else(|| "dataset_access_approval".to_owned()),
                required_action: read_action.as_str().to_owned(),
            }
        }
    } else {
        DocumentAccessPosture::DirectRead {
            cls_masked: doc.facets.get("cls_masked").is_some_and(|v| v == "true"),
            rls_filtered: !discovery_filter.rls_must.is_empty(),
            aggregate_safe,
        }
    }
}

fn doc_all_facet_values(item: &AuthorizedSearchDoc, key: &str) -> Vec<String> {
    let mut vals: Vec<String> = Vec::new();
    let push_unique = |out: &mut Vec<String>, candidate: &str| {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    };

    if let Some(multi) = item.doc.metadata.multi_facets.get(key) {
        for v in multi {
            push_unique(&mut vals, v);
        }
    }
    if let Some(single) = item.doc.facets.get(key) {
        push_unique(&mut vals, single);
    }

    match key {
        "content_type" => push_unique(&mut vals, item.doc.content_type().as_str()),
        "entity_type" => push_unique(&mut vals, &item.doc.entity_type),
        "slice_id" => push_unique(&mut vals, item.doc.slice_id.as_str()),
        "dq_band" => {
            if item.doc.metadata.dq_score.is_some()
                || matches!(
                    item.doc.content_type(),
                    SearchContentType::Dataset
                        | SearchContentType::UnstructuredCollection
                        | SearchContentType::DataProduct
                )
            {
                push_unique(&mut vals, dq_score_to_band(item.doc.metadata.dq_score));
            }
        }
        "policy_posture" => {
            for tok in item.posture.posture_facet_tokens() {
                push_unique(&mut vals, tok);
            }
        }
        "domain_id" => {
            if vals.is_empty()
                && let Some(dom) = item.doc.facets.get("domain")
            {
                push_unique(&mut vals, dom);
            }
        }
        _ => {}
    }

    vals
}

fn matches_disjunctive_filters(
    item: &AuthorizedSearchDoc,
    filters: &BTreeMap<String, BTreeSet<String>>,
    exclude_facet: Option<&str>,
) -> bool {
    filters
        .iter()
        .filter(|(k, vals)| !vals.is_empty() && exclude_facet.is_none_or(|ex| ex != k.as_str()))
        .all(|(key, allowed_values)| {
            let doc_vals = doc_all_facet_values(item, key);
            doc_vals.iter().any(|dv| {
                allowed_values
                    .iter()
                    .any(|av| dv.eq_ignore_ascii_case(av))
            })
        })
}

fn compute_disjunctive_facet_counts(
    pool: &[&TextMatchedDoc<'_>],
    active_filters: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, Vec<FacetBucket>> {
    const CANONICAL_KEYS: [&str; 19] = [
        "content_type",
        "domain_id",
        "sub_domain_id",
        "classification",
        "trust_badge",
        "structure",
        "modality",
        "engine",
        "storage_format",
        "dq_band",
        "perspective",
        "additivity",
        "regulation",
        "ontology_concept",
        "ontology_object",
        "lifecycle_status",
        "owner",
        "steward",
        "policy_posture",
    ];

    let mut keys: BTreeSet<&str> = CANONICAL_KEYS.into_iter().collect();
    for k in active_filters.keys() {
        keys.insert(k.as_str());
    }

    keys.into_iter()
        .filter_map(|facet_key| {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for tm in pool {
                if !matches_disjunctive_filters(tm.item, active_filters, Some(facet_key)) {
                    continue;
                }
                for val in doc_all_facet_values(tm.item, facet_key) {
                    *counts.entry(val).or_insert(0) += 1;
                }
            }
            if counts.is_empty() {
                return None;
            }
            let mut buckets: Vec<FacetBucket> = counts
                .into_iter()
                .map(|(value, count)| FacetBucket { value, count })
                .collect();
            buckets.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
            Some((facet_key.to_owned(), buckets))
        })
        .collect()
}

fn build_zero_leak_disambiguation(
    triggered_homonyms: &[portico_core::HomonymEntry],
    pool: &[&TextMatchedDoc<'_>],
    active_filters: &BTreeMap<String, BTreeSet<String>>,
) -> Option<DisambiguationPrompt> {
    for hom in triggered_homonyms {
        // Skip prompt if user already narrowed by any sense's facet+value.
        let already_narrowed = hom.senses.iter().any(|s| {
            active_filters
                .get(&s.filter_facet)
                .is_some_and(|vals| vals.iter().any(|v| v.eq_ignore_ascii_case(&s.filter_value)))
        });
        if already_narrowed {
            continue;
        }
        let senses: Vec<DisambiguationSenseCount> = hom
            .senses
            .iter()
            .filter_map(|sense| {
                let count = pool
                    .iter()
                    .filter(|tm| {
                        doc_all_facet_values(tm.item, &sense.filter_facet)
                            .iter()
                            .any(|v| v.eq_ignore_ascii_case(&sense.filter_value))
                    })
                    .count();
                (count > 0).then(|| DisambiguationSenseCount {
                    sense: sense.clone(),
                    accessible_count: count,
                })
            })
            .collect();
        if senses.len() >= 2 {
            return Some(DisambiguationPrompt {
                homonym_id: hom.id.clone(),
                term: hom.term.clone(),
                display_label: hom.display_label.clone(),
                reason: hom.reason.clone(),
                senses,
            });
        }
    }
    None
}

fn is_expansion_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "a" | "an"
            | "and"
            | "as"
            | "at"
            | "by"
            | "for"
            | "from"
            | "in"
            | "is"
            | "of"
            | "on"
            | "one"
            | "or"
            | "per"
            | "the"
            | "to"
            | "with"
    )
}

fn compute_expanded_sparse_score(
    expanded_terms: &[ExpandedTerm],
    doc: &SearchDocument,
) -> (f64, Vec<MatchReason>, bool, bool) {
    if expanded_terms.is_empty() {
        return (0.0, Vec::new(), false, false);
    }

    let id_tokens = tokenize_field(&doc.id);
    let title_tokens = tokenize_field(&doc.title);
    let keyword_tokens: Vec<String> = doc
        .keywords
        .iter()
        .flat_map(|kw| tokenize_field(kw))
        .collect();
    let body_tokens = tokenize_field(&doc.body);
    let onto_tokens: Vec<String> = doc
        .metadata
        .ontology_node_ids
        .iter()
        .flat_map(|n| tokenize_field(n))
        .collect();

    let mut total_score = 0.0_f64;
    let mut weight_sum = 0.0_f64;
    let mut reasons: Vec<MatchReason> = Vec::new();
    let mut onto_hop = false;
    let mut onto_direct = false;

    for exp in expanded_terms {
        let is_exact = matches!(exp.kind, ExpansionKind::Exact);
        let raw_sub = tokenize_query(&exp.term);
        let sub_tokens: Vec<String> = if is_exact {
            raw_sub
        } else {
            raw_sub
                .into_iter()
                .filter(|t| t.len() >= 2 && !is_expansion_stopword(t))
                .collect()
        };
        if sub_tokens.is_empty() {
            continue;
        }
        let mut best_term_score = 0.0_f64;
        let mut matched_sub_count = 0usize;
        let mut matched_id = false;
        let mut matched_title = false;
        let mut matched_kw = false;

        for q_tok in &sub_tokens {
            let id_s = field_token_match_score(q_tok, &id_tokens) * SPARSE_WEIGHT_ID;
            let title_s = field_token_match_score(q_tok, &title_tokens) * SPARSE_WEIGHT_TITLE;
            let kw_s = field_token_match_score(q_tok, &keyword_tokens) * SPARSE_WEIGHT_KEYWORDS;
            let body_s = field_token_match_score(q_tok, &body_tokens) * SPARSE_WEIGHT_BODY;
            let onto_s = field_token_match_score(q_tok, &onto_tokens) * SPARSE_WEIGHT_KEYWORDS;
            let combined = id_s + title_s + kw_s + body_s;
            if combined > 0.0 {
                matched_sub_count += 1;
            }
            if id_s >= SPARSE_WEIGHT_ID * 0.99 {
                matched_id = true;
            }
            if title_s >= SPARSE_WEIGHT_TITLE * 0.99 {
                matched_title = true;
            }
            if kw_s >= SPARSE_WEIGHT_KEYWORDS * 0.99 {
                matched_kw = true;
            }
            if onto_s > 0.0 {
                onto_direct = true;
            }
            best_term_score += combined;
        }
        weight_sum += exp.weight;
        // For multi-word expanded phrases (e.g. "Transaction Cost Analysis"), require at least
        // 2 distinct significant tokens OR a strong identifier/title hit so generic words don't cause noise.
        if !is_exact && sub_tokens.len() >= 3 && matched_sub_count < 2 && !matched_id && !matched_kw
        {
            continue;
        }
        let avg_sub = best_term_score / usize_to_f64(sub_tokens.len());
        if avg_sub <= 0.0 {
            continue;
        }
        total_score += avg_sub * exp.weight;

        match &exp.kind {
            ExpansionKind::Exact => {
                if matched_id && reasons.len() < 4 {
                    push_unique_reason(
                        &mut reasons,
                        MatchReason::ExactIdentifier {
                            field: doc.id.clone(),
                        },
                    );
                } else if matched_title && reasons.len() < 4 {
                    push_unique_reason(&mut reasons, MatchReason::ExactTitle);
                } else if matched_kw && reasons.len() < 4 {
                    push_unique_reason(
                        &mut reasons,
                        MatchReason::ColumnOrFieldMatch {
                            field_name: exp.term.clone(),
                        },
                    );
                }
            }
            ExpansionKind::AcronymExpansion { source, .. } => {
                push_unique_reason(
                    &mut reasons,
                    MatchReason::AcronymExpansion {
                        acronym: source.clone(),
                        expanded: exp.term.clone(),
                    },
                );
            }
            ExpansionKind::GlossarySynonym {
                source,
                canonical,
                glossary_term_id,
            } => {
                let target_label = if canonical.eq_ignore_ascii_case(source) {
                    exp.term.clone()
                } else {
                    canonical.clone()
                };
                push_unique_reason(
                    &mut reasons,
                    MatchReason::GlossarySynonym {
                        matched: source.clone(),
                        canonical: target_label,
                        term_id: glossary_term_id.clone(),
                    },
                );
            }
            ExpansionKind::ObjectKeyAlias {
                source,
                canonical_key,
                ..
            } => {
                push_unique_reason(
                    &mut reasons,
                    MatchReason::ObjectKeyAlias {
                        alias: source.clone(),
                        canonical_key: canonical_key.clone(),
                    },
                );
            }
            ExpansionKind::OntologyNarrower {
                source_concept,
                target_concept,
            } => {
                onto_hop = true;
                push_unique_reason(
                    &mut reasons,
                    MatchReason::OntologyHierarchy {
                        relation: format!("narrower of {source_concept}"),
                        concept_name: target_concept.clone(),
                    },
                );
            }
            ExpansionKind::OntologyRelated {
                source_concept,
                target_concept,
            } => {
                onto_hop = true;
                push_unique_reason(
                    &mut reasons,
                    MatchReason::OntologyHierarchy {
                        relation: format!("related to {source_concept}"),
                        concept_name: target_concept.clone(),
                    },
                );
            }
        }
    }

    let normalized = if weight_sum > 0.0 {
        total_score / weight_sum.min(3.0)
    } else {
        0.0
    };
    (normalized, reasons, onto_hop, onto_direct)
}

fn push_unique_reason(out: &mut Vec<MatchReason>, reason: MatchReason) {
    if out.len() < 4 && !out.contains(&reason) {
        out.push(reason);
    }
}

fn rank_sort_and_paginate_faceted(
    candidates: &[&TextMatchedDoc<'_>],
    has_text_query: bool,
    rrf_k: f64,
    sort: SearchSort,
    offset: usize,
    limit: usize,
) -> Vec<FacetedSearchHit> {
    if limit == 0 || candidates.is_empty() {
        return Vec::new();
    }

    let dense_ranks = if has_text_query {
        let mut ranked: Vec<(&str, f64)> = candidates
            .iter()
            .filter_map(|c| (c.dense_score > 0.0).then_some((c.item.doc.id.as_str(), c.dense_score)))
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        ranked
            .into_iter()
            .enumerate()
            .map(|(i, (id, _))| (id, i + 1))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };

    let sparse_ranks = if has_text_query {
        let mut ranked: Vec<(&str, f64)> = candidates
            .iter()
            .filter_map(|c| {
                (c.sparse_score > 0.0).then_some((c.item.doc.id.as_str(), c.sparse_score))
            })
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        ranked
            .into_iter()
            .enumerate()
            .map(|(i, (id, _))| (id, i + 1))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };

    let mut hits: Vec<FacetedSearchHit> = candidates
        .iter()
        .map(|cand| {
            let dense_rrf = dense_ranks
                .get(cand.item.doc.id.as_str())
                .map_or(0.0, |&r| 1.0 / (rrf_k + usize_to_f64(r)));
            let sparse_rrf = sparse_ranks
                .get(cand.item.doc.id.as_str())
                .map_or(0.0, |&r| 1.0 / (rrf_k + usize_to_f64(r)));
            let rrf_score = dense_rrf + sparse_rrf;
            let boost = 1.0
                + if cand.item.doc.metadata.is_authoritative_sor {
                    BOOST_AUTHORITATIVE_SOR
                } else {
                    0.0
                }
                + if cand.item.doc.metadata.is_certified {
                    BOOST_CERTIFIED
                } else {
                    0.0
                }
                + if cand.matched_direct_ontology {
                    BOOST_ONTOLOGY_DIRECT
                } else if cand.matched_via_ontology_hop {
                    BOOST_ONTOLOGY_HOP
                } else {
                    0.0
                };
            let base = if has_text_query { rrf_score } else { 1.0 };
            FacetedSearchHit {
                document: cand.item.doc.clone(),
                dense_score: cand.dense_score,
                sparse_score: cand.sparse_score,
                rrf_score,
                final_score: base * boost,
                access_posture: cand.item.posture.clone(),
                match_reasons: cand.match_reasons.clone(),
            }
        })
        .collect();

    match sort {
        SearchSort::Relevance => hits.sort_by(|a, b| {
            b.final_score
                .total_cmp(&a.final_score)
                .then_with(|| a.document.title.cmp(&b.document.title))
                .then_with(|| a.document.id.cmp(&b.document.id))
        }),
        SearchSort::DqScoreDesc => hits.sort_by(|a, b| {
            b.document
                .metadata
                .dq_score
                .unwrap_or(0)
                .cmp(&a.document.metadata.dq_score.unwrap_or(0))
                .then_with(|| b.final_score.total_cmp(&a.final_score))
                .then_with(|| a.document.title.cmp(&b.document.title))
        }),
        SearchSort::TrustFirst => hits.sort_by(|a, b| {
            b.document
                .metadata
                .is_authoritative_sor
                .cmp(&a.document.metadata.is_authoritative_sor)
                .then_with(|| {
                    b.document
                        .metadata
                        .is_certified
                        .cmp(&a.document.metadata.is_certified)
                })
                .then_with(|| {
                    b.document
                        .metadata
                        .dq_score
                        .unwrap_or(0)
                        .cmp(&a.document.metadata.dq_score.unwrap_or(0))
                })
                .then_with(|| b.final_score.total_cmp(&a.final_score))
                .then_with(|| a.document.title.cmp(&b.document.title))
        }),
        SearchSort::TitleAsc => hits.sort_by(|a, b| {
            a.document
                .title
                .to_ascii_lowercase()
                .cmp(&b.document.title.to_ascii_lowercase())
                .then_with(|| a.document.id.cmp(&b.document.id))
        }),
    }

    hits.into_iter().skip(offset).take(limit).collect()
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use portico_core::{
        AgentId, AgentPolicy, DelegationId, KafkaSpec, NavigationSpec, PolicySet, RoleRegistry,
        RoutePattern, SearchFacetSpec, SearchFieldSpec, SearchSpec, SecuritySpec, ServiceSpec,
        ServiceTransport, SliceImpl, StorageSpec, TopicName, UserId,
    };

    const TEST_CEDAR_POLICIES: &str = r#"
        @id("consumer-catalog")
        permit(
            principal in Role::"data_consumer",
            action in [Action::"ViewCatalog", Action::"ViewAccessQueue"],
            resource
        ) when {
            resource.dataset == "portico.catalog"
        };

        @id("owner-catalog-and-restricted")
        permit(
            principal in Role::"data_owner",
            action in [Action::"ViewCatalog", Action::"ViewRestricted", Action::"ViewAccessQueue"],
            resource
        ) when {
            ["portico.catalog", "portico.restricted"].contains(resource.dataset)
        };

        @id("governor-emea-rls")
        permit(
            principal in Role::"data_governor",
            action == Action::"ViewRegional",
            resource
        ) when {
            resource.dataset == "portico.regional" &&
            resource.region == "EMEA"
        };
    "#;

    fn test_evaluator() -> CedarEvaluator {
        let policies = PolicySet::parse(TEST_CEDAR_POLICIES).expect("valid test cedar policies");
        CedarEvaluator::new(policies, RoleRegistry::default_portico())
    }

    struct DocSpec<'a> {
        id: &'a str,
        slice: &'a str,
        entity_type: &'a str,
        title: &'a str,
        body: &'a str,
        keywords: &'a [&'a str],
        facets: &'a [(&'a str, &'a str)],
        allowed_principals: &'a [&'a str],
        action: &'a str,
        dataset: &'a str,
    }

    fn make_doc(spec: &DocSpec<'_>) -> SearchDocument {
        SearchDocument {
            id: spec.id.to_owned(),
            slice_id: SliceId::parse(spec.slice).expect("valid slice id"),
            entity_type: spec.entity_type.to_owned(),
            title: spec.title.to_owned(),
            body: spec.body.to_owned(),
            keywords: spec.keywords.iter().map(|s| (*s).to_owned()).collect(),
            facets: spec
                .facets
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            allowed_principals: spec
                .allowed_principals
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            required_action: ActionName::parse(spec.action).expect("valid action"),
            dataset: DatasetId::parse(spec.dataset).expect("valid dataset"),
            deep_link_route: format!("/{}/{}", spec.slice, spec.id),
            drawer_supported: true,
            pin_widget_id: Some(format!("{}-card", spec.slice)),
            metadata: SearchDocMetadata::default(),
        }
    }

    fn seed_engine() -> HybridSearchEngine {
        let engine = HybridSearchEngine::in_memory();

        engine.upsert(make_doc(&DocSpec {
            id: "REQ-2041",
            slice: "access_requests",
            entity_type: "access_request",
            title: "Access Request REQ-2041: Treasury Dataset Read",
            body: "Approval request for read-only consumer access to treasury reporting.",
            keywords: &["REQ-2041", "treasury", "approval"],
            facets: &[
                ("classification", "internal"),
                ("status", "pending"),
                ("entity_type", "access_request"),
            ],
            allowed_principals: &["role:data_consumer", "role:data_owner"],
            action: "Action::ViewAccessQueue",
            dataset: "portico.catalog",
        }));

        engine.upsert(make_doc(&DocSpec {
            id: "DS-LIQ-01",
            slice: "treasury",
            entity_type: "dataset",
            title: "Intraday Liquidity Buffer Monitor",
            body: "Real-time intraday liquidity coverage ratio and cash reserve positions.",
            keywords: &["liquidity", "cash", "treasury", "buffer"],
            facets: &[
                ("classification", "public"),
                ("status", "active"),
                ("entity_type", "dataset"),
            ],
            allowed_principals: &["role:data_consumer", "role:data_owner"],
            action: "Action::ViewCatalog",
            dataset: "portico.catalog",
        }));

        engine.upsert(make_doc(&DocSpec {
            id: "DS-TRD-02",
            slice: "trading",
            entity_type: "dataset",
            title: "Caspian Trading Desk Executions",
            body: "Equities trading executions and venue fill quality across markets.",
            keywords: &["trading", "caspian", "executions"],
            facets: &[
                ("classification", "public"),
                ("status", "active"),
                ("entity_type", "dataset"),
            ],
            allowed_principals: &["Role::data_consumer", "Role::data_owner"],
            action: "Action::ViewCatalog",
            dataset: "portico.catalog",
        }));

        // Restricted document: only data_owner + ViewRestricted on portico.restricted.
        engine.upsert(make_doc(&DocSpec {
            id: "SEC-9999",
            slice: "governance",
            entity_type: "policy",
            title: "Confidential Governance Liquidity Stress Plan",
            body: "Restricted executive liquidity stress scenario and board governance memo.",
            keywords: &["restricted", "liquidity", "governance", "REQ-2041"],
            facets: &[
                ("classification", "restricted"),
                ("status", "sealed"),
                ("entity_type", "policy"),
            ],
            allowed_principals: &["role:data_owner"],
            action: "Action::ViewRestricted",
            dataset: "portico.restricted",
        }));

        engine
    }

    #[test]
    fn acl_prefilter_hides_restricted_docs_and_prevents_facet_leak() {
        let engine = seed_engine();
        let evaluator = test_evaluator();
        let revocations = RevocationStore::new();

        let consumer = Principal::Human(UserId::parse("bob").unwrap());
        let consumer_roles = [RoleName::parse("data_consumer").unwrap()];

        let res = engine.search(
            &SearchQuery::new("liquidity"),
            &consumer,
            &consumer_roles,
            &[],
            &evaluator,
            &revocations,
        );

        // Consumer sees 3 accessible docs in catalog, NEVER the restricted 4th doc.
        assert_eq!(res.total_accessible, 3);
        assert!(res.hits.iter().all(|h| h.document.id != "SEC-9999"));
        assert_eq!(res.hits[0].document.id, "DS-LIQ-01");

        // Zero-leak facets: "restricted", "sealed", and "policy" MUST NOT appear at all!
        let class_buckets = res
            .facet_counts
            .get("classification")
            .expect("classification facet present");
        assert!(class_buckets.iter().all(|b| b.value != "restricted"));
        assert_eq!(
            class_buckets.iter().map(|b| b.count).sum::<usize>(),
            res.total_accessible
        );

        let status_buckets = res
            .facet_counts
            .get("status")
            .expect("status facet present");
        assert!(status_buckets.iter().all(|b| b.value != "sealed"));

        let entity_buckets = res
            .facet_counts
            .get("entity_type")
            .expect("entity_type facet present");
        assert!(entity_buckets.iter().all(|b| b.value != "policy"));

        // Data owner DOES see all 4 docs including SEC-9999 and the "restricted" facet bucket.
        let owner = Principal::Human(UserId::parse("alice").unwrap());
        let owner_roles = [RoleName::parse("data_owner").unwrap()];
        let owner_res = engine.search(
            &SearchQuery::new("liquidity"),
            &owner,
            &owner_roles,
            &[],
            &evaluator,
            &revocations,
        );
        assert_eq!(owner_res.total_accessible, 4);
        assert!(owner_res.hits.iter().any(|h| h.document.id == "SEC-9999"));
        assert!(
            owner_res
                .facet_counts
                .get("classification")
                .expect("classification facet")
                .iter()
                .any(|b| b.value == "restricted" && b.count == 1)
        );
    }

    #[test]
    fn obo_subject_intersect_agent_and_instant_revocation() {
        let engine = seed_engine();
        let evaluator = test_evaluator();
        let revocations = RevocationStore::new();
        let delegation_id = DelegationId::parse("deleg-search-1").unwrap();

        // Alice (data_owner + data_consumer) delegates to sql-copilot (data_consumer only).
        // OBO intersection MUST restrict the agent to data_consumer docs only (no SEC-9999).
        let obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("sql-copilot").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: delegation_id.clone(),
            scopes: vec![
                ActionName::parse("Action::ViewCatalog").unwrap(),
                ActionName::parse("Action::ViewAccessQueue").unwrap(),
                ActionName::parse("Action::ViewRestricted").unwrap(),
            ],
        };
        let subject_roles = [
            RoleName::parse("data_owner").unwrap(),
            RoleName::parse("data_consumer").unwrap(),
        ];
        let agent_roles = [RoleName::parse("data_consumer").unwrap()];

        let active_res = engine.search(
            &SearchQuery::new("liquidity"),
            &obo,
            &subject_roles,
            &agent_roles,
            &evaluator,
            &revocations,
        );
        assert_eq!(active_res.total_accessible, 3);
        assert!(active_res.hits.iter().all(|h| h.document.id != "SEC-9999"));
        assert!(
            active_res
                .acl_filter_summary
                .contains(&"Role::data_consumer".to_owned())
        );
        assert!(
            !active_res
                .acl_filter_summary
                .contains(&"Role::data_owner".to_owned())
        );

        // Instant OBO revocation immediately returns 0 hits, 0 total_accessible, empty facets.
        revocations.revoke_delegation(delegation_id);
        let revoked_res = engine.search(
            &SearchQuery::new("liquidity"),
            &obo,
            &subject_roles,
            &agent_roles,
            &evaluator,
            &revocations,
        );
        assert_eq!(revoked_res.total_accessible, 0);
        assert!(revoked_res.hits.is_empty());
        assert!(revoked_res.facet_counts.is_empty());
        assert!(revoked_res.acl_filter_summary.is_empty());
    }

    #[test]
    fn hybrid_rrf_combines_exact_sparse_identifiers_and_trigram_semantic_matches() {
        let engine = seed_engine();
        let evaluator = test_evaluator();
        let revocations = RevocationStore::new();
        let consumer = Principal::Human(UserId::parse("bob").unwrap());
        let roles = [RoleName::parse("data_consumer").unwrap()];

        // 1. Exact sparse identifier match: REQ-2041.
        let id_res = engine.search(
            &SearchQuery::new("REQ-2041"),
            &consumer,
            &roles,
            &[],
            &evaluator,
            &revocations,
        );
        assert_eq!(id_res.hits.len(), 1);
        assert_eq!(id_res.hits[0].document.id, "REQ-2041");
        assert!(id_res.hits[0].sparse_score >= SPARSE_WEIGHT_ID + SPARSE_WEIGHT_TITLE);
        assert!(id_res.hits[0].dense_score > 0.0);
        let expected_rrf = (1.0 / (DEFAULT_RRF_K + 1.0)) + (1.0 / (DEFAULT_RRF_K + 1.0));
        assert!((id_res.hits[0].rrf_score - expected_rrf).abs() < 1e-12);

        // 2. Partial stem match: "liquidi" -> "Intraday Liquidity Buffer Monitor".
        let stem_res = engine.search(
            &SearchQuery::new("liquidi"),
            &consumer,
            &roles,
            &[],
            &evaluator,
            &revocations,
        );
        assert!(!stem_res.hits.is_empty());
        assert_eq!(stem_res.hits[0].document.id, "DS-LIQ-01");
        assert!(stem_res.hits[0].dense_score > 0.0);
        assert!(stem_res.hits[0].sparse_score > 0.0);

        // 3. Semantic typo match (sparse = 0.0, dense 3-gram cosine > 0.0): "liqudity" -> "liquidity".
        let typo_res = engine.search(
            &SearchQuery::new("liqudity"),
            &consumer,
            &roles,
            &[],
            &evaluator,
            &revocations,
        );
        assert!(!typo_res.hits.is_empty());
        assert_eq!(typo_res.hits[0].document.id, "DS-LIQ-01");
        assert!(typo_res.hits[0].sparse_score.abs() < f64::EPSILON);
        assert!(typo_res.hits[0].dense_score > 0.0);
        assert!(typo_res.hits[0].rrf_score > 0.0);

        // 4. Facet filtering + non-self facet counts.
        let filtered_res = engine.search(
            &SearchQuery::new("").with_facet_filter("entity_type", "dataset"),
            &consumer,
            &roles,
            &[],
            &evaluator,
            &revocations,
        );
        assert_eq!(filtered_res.total_accessible, 3);
        assert_eq!(filtered_res.hits.len(), 2);
        assert!(
            filtered_res
                .hits
                .iter()
                .all(|h| h.document.entity_type == "dataset")
        );
        // Non-self facet count on `entity_type` still reports both accessible entity types.
        let entity_buckets = filtered_res.facet_counts.get("entity_type").unwrap();
        assert_eq!(entity_buckets.len(), 2);
        // Dependent facet `classification` reflects the active `entity_type=dataset` filter.
        let class_buckets = filtered_res.facet_counts.get("classification").unwrap();
        assert_eq!(
            class_buckets,
            &vec![FacetBucket {
                value: "public".to_owned(),
                count: 2,
            }]
        );
    }

    #[test]
    fn rls_predicates_from_qdrant_acl_filter_are_enforced() {
        let engine = HybridSearchEngine::in_memory();
        engine.upsert(make_doc(&DocSpec {
            id: "REG-EMEA-1",
            slice: "governance",
            entity_type: "dataset",
            title: "EMEA Liquidity Governance Report",
            body: "Regional governance report for EMEA.",
            keywords: &["emea", "governance"],
            facets: &[("region", "EMEA"), ("entity_type", "dataset")],
            allowed_principals: &["Role::data_governor"],
            action: "Action::ViewRegional",
            dataset: "portico.regional",
        }));
        engine.upsert(make_doc(&DocSpec {
            id: "REG-APAC-1",
            slice: "governance",
            entity_type: "dataset",
            title: "APAC Liquidity Governance Report",
            body: "Regional governance report for APAC.",
            keywords: &["apac", "governance"],
            facets: &[("region", "APAC"), ("entity_type", "dataset")],
            allowed_principals: &["Role::data_governor"],
            action: "Action::ViewRegional",
            dataset: "portico.regional",
        }));

        let evaluator = test_evaluator();
        let revocations = RevocationStore::new();
        let governor = Principal::Human(UserId::parse("carol").unwrap());
        let roles = [RoleName::parse("enterprise_data_governor").unwrap()];

        let res = engine.search(
            &SearchQuery::new("govern"),
            &governor,
            &roles,
            &[],
            &evaluator,
            &revocations,
        );

        assert_eq!(res.total_accessible, 1);
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].document.id, "REG-EMEA-1");
        assert!(res.acl_filter_summary.contains(&"rls:region=EMEA".to_owned()));
        assert!(
            res.facet_counts
                .get("region")
                .expect("region facet")
                .iter()
                .all(|b| b.value == "EMEA")
        );
    }

    #[test]
    fn qdrant_collection_schema_json_derives_valid_json_with_acl_and_facets() {
        let manifest = CapabilityManifest {
            schema_version: "1.0".to_owned(),
            id: SliceId::parse("access_requests").unwrap(),
            version: "1.0.0".to_owned(),
            implementation: SliceImpl::Roc,
            service: ServiceSpec {
                transport: ServiceTransport::InProcess,
                upstream: None,
                mount_path: "/mfe/access_requests".to_owned(),
                health_path: "/healthz".to_owned(),
                route_actions: BTreeMap::new(),
            },
            storage: StorageSpec::default(),
            messaging: KafkaSpec::default(),
            security: SecuritySpec {
                cedar_policies: "policies.cedar".to_owned(),
                namespace: "access_requests".to_owned(),
                agent_policy: AgentPolicy {
                    allow_autonomous: false,
                    allow_obo: true,
                    human_approval_actions: Vec::new(),
                },
            },
            navigation: NavigationSpec::default(),
            widgets: Vec::new(),
            search: Some(SearchSpec {
                entity_type: "access_request".to_owned(),
                display_name: "Access Requests".to_owned(),
                kafka_topic: TopicName::parse("portico.access_requests.search").unwrap(),
                snapshot_path: "/snapshot".to_owned(),
                fields: vec![SearchFieldSpec {
                    name: "title".to_owned(),
                    source: "title".to_owned(),
                    dense: true,
                    sparse: true,
                    boost: 3.0,
                }],
                facets: vec![
                    SearchFacetSpec {
                        name: "classification".to_owned(),
                        facet_type: "keyword".to_owned(),
                        label: "Classification".to_owned(),
                    },
                    SearchFacetSpec {
                        name: "created_at".to_owned(),
                        facet_type: "datetime".to_owned(),
                        label: "Created".to_owned(),
                    },
                ],
                acl_action: ActionName::parse("Action::ViewAccessQueue").unwrap(),
                deep_link_route: RoutePattern::parse("/govern/access-requests/:id").unwrap(),
                deep_link_widget: None,
                drawer_supported: true,
            }),
        };

        let json = HybridSearchEngine::qdrant_collection_schema_json(&[manifest]);
        assert!(
            is_valid_json(&json),
            "derived Qdrant schema must be valid JSON: {json}"
        );
        assert!(json.contains("\"collection\":\"portico_portal_v1\""));
        assert!(json.contains("\"dense\":"));
        assert!(json.contains("\"sparse\":"));
        assert!(json.contains("\"allowed_principals\":{\"type\":\"keyword\",\"is_tenant\":true}"));
        assert!(json.contains("\"classification\":{\"type\":\"keyword\"}"));
        assert!(json.contains("\"created_at\":{\"type\":\"datetime\"}"));
        assert!(json.contains("\"entity_type\":\"access_request\""));
    }

    #[test]
    fn backend_upsert_and_delete_roundtrip() {
        let backend = Arc::new(InMemorySearchBackend::new());
        let engine = HybridSearchEngine::new(Arc::clone(&backend) as Arc<dyn SearchBackend>)
            .with_rrf_k(30.0);
        assert!((engine.rrf_k() - 30.0).abs() < f64::EPSILON);
        assert!(backend.is_empty());

        let doc = make_doc(&DocSpec {
            id: "DOC-1",
            slice: "catalog",
            entity_type: "dataset",
            title: "Sample",
            body: "Body text",
            keywords: &["sample"],
            facets: &[],
            allowed_principals: &["role:data_consumer"],
            action: "Action::ViewCatalog",
            dataset: "portico.catalog",
        });
        engine.upsert(doc);
        assert_eq!(backend.len(), 1);
        assert!(engine.delete("DOC-1"));
        assert!(!engine.delete("DOC-1"));
        assert!(backend.is_empty());
    }

    /// Minimal zero-dependency RFC 8259 JSON syntax validator for schema tests.
    fn is_valid_json(input: &str) -> bool {
        struct Parser<'a> {
            bytes: &'a [u8],
            pos: usize,
        }
        impl Parser<'_> {
            fn skip_ws(&mut self) {
                while let Some(&b) = self.bytes.get(self.pos) {
                    if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
            fn parse_value(&mut self) -> bool {
                self.skip_ws();
                match self.bytes.get(self.pos).copied() {
                    Some(b'{') => self.parse_object(),
                    Some(b'[') => self.parse_array(),
                    Some(b'"') => self.parse_string(),
                    Some(b't') => self.consume(b"true"),
                    Some(b'f') => self.consume(b"false"),
                    Some(b'n') => self.consume(b"null"),
                    Some(b'-' | b'0'..=b'9') => self.parse_number(),
                    _ => false,
                }
            }
            fn consume(&mut self, literal: &[u8]) -> bool {
                if self.bytes[self.pos..].starts_with(literal) {
                    self.pos += literal.len();
                    true
                } else {
                    false
                }
            }
            fn parse_string(&mut self) -> bool {
                if self.bytes.get(self.pos) != Some(&b'"') {
                    return false;
                }
                self.pos += 1;
                while let Some(&b) = self.bytes.get(self.pos) {
                    self.pos += 1;
                    match b {
                        b'"' => return true,
                        b'\\' => {
                            if self.pos >= self.bytes.len() {
                                return false;
                            }
                            self.pos += 1;
                        }
                        0x00..=0x1f => return false,
                        _ => {}
                    }
                }
                false
            }
            fn parse_number(&mut self) -> bool {
                if self.bytes.get(self.pos) == Some(&b'-') {
                    self.pos += 1;
                }
                let start = self.pos;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return false;
                }
                if self.bytes.get(self.pos) == Some(&b'.') {
                    self.pos += 1;
                    let frac_start = self.pos;
                    while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    if self.pos == frac_start {
                        return false;
                    }
                }
                true
            }
            fn parse_array(&mut self) -> bool {
                self.pos += 1;
                self.skip_ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return true;
                }
                loop {
                    if !self.parse_value() {
                        return false;
                    }
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(&b',') => self.pos += 1,
                        Some(&b']') => {
                            self.pos += 1;
                            return true;
                        }
                        _ => return false,
                    }
                }
            }
            fn parse_object(&mut self) -> bool {
                self.pos += 1;
                self.skip_ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return true;
                }
                loop {
                    self.skip_ws();
                    if !self.parse_string() {
                        return false;
                    }
                    self.skip_ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return false;
                    }
                    self.pos += 1;
                    if !self.parse_value() {
                        return false;
                    }
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(&b',') => self.pos += 1,
                        Some(&b'}') => {
                            self.pos += 1;
                            return true;
                        }
                        _ => return false,
                    }
                }
            }
        }

        let mut parser = Parser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        if !parser.parse_value() {
            return false;
        }
        parser.skip_ws();
        parser.pos == parser.bytes.len()
    }

    #[test]
    fn faceted_search_enforces_two_tier_discovery_vs_read_disjunctive_facets_and_lexicon() {
        let cedar = r#"
            @id("browse-catalog-all")
            permit(
                principal in Role::"data_consumer",
                action == Action::"BrowseCatalog",
                resource
            ) when { resource.namespace == "data_catalog" };

            @id("browse-catalog-owner")
            permit(
                principal in Role::"data_owner",
                action in [Action::"BrowseCatalog", Action::"QueryAggregate", Action::"BrowseDark"],
                resource
            );
        "#;
        let evaluator = CedarEvaluator::new(
            PolicySet::parse(cedar).expect("valid cedar"),
            RoleRegistry::default_portico(),
        );
        let revocations = RevocationStore::new();
        let engine = HybridSearchEngine::in_memory();

        // 1. Discoverable to Bob, but Read Gate requires Action::QueryAggregate (Alice only)
        let risk_doc = SearchDocument {
            id: "am.risk_exposures".to_owned(),
            slice_id: SliceId::parse("data_catalog").unwrap(),
            entity_type: "dataset".to_owned(),
            title: "Risk Exposures (DV01 & VaR99)".to_owned(),
            body: "Ex-ante portfolio risk exposures with dv01_usd and var_99_usd.".to_owned(),
            keywords: vec!["dv01_usd".to_owned(), "var_99_usd".to_owned(), "aum".to_owned()],
            facets: BTreeMap::from([
                ("domain_id".to_owned(), "ig".to_owned()),
                ("sub_domain_id".to_owned(), "ig_risk_model_analytics_ex_ante".to_owned()),
                ("classification".to_owned(), "CONFIDENTIAL".to_owned()),
                ("perspective".to_owned(), "risk".to_owned()),
            ]),
            allowed_principals: vec!["Role::data_owner".to_owned(), "Role::data_consumer".to_owned()],
            required_action: ActionName::parse("Action::BrowseCatalog").unwrap(),
            dataset: DatasetId::parse("data_catalog.assets").unwrap(),
            deep_link_route: "/catalog/am.risk_exposures".to_owned(),
            drawer_supported: true,
            pin_widget_id: None,
            metadata: SearchDocMetadata::default(),
        }
        .with_data_access_gate(
            ActionName::parse("Action::QueryAggregate").unwrap(),
            Some(DatasetId::parse("markets.venues").unwrap()),
            "dataset_access_approval",
        )
        .with_multi_facets("regulation", ["BCBS 239", "SEC Rule 18f-4"])
        .with_dq_score(97)
        .with_authoritative_sor(true)
        .with_certified(true);

        // 2. Finance GAAP AUM doc (discoverable + readable by both)
        let aum_doc = SearchDocument {
            id: "gf.aum_gaap".to_owned(),
            slice_id: SliceId::parse("data_catalog").unwrap(),
            entity_type: "semantic_metric".to_owned(),
            title: "Official GAAP AUM".to_owned(),
            body: "Settled fee-earning Assets Under Management.".to_owned(),
            keywords: vec!["aum".to_owned(), "gaap".to_owned()],
            facets: BTreeMap::from([
                ("domain_id".to_owned(), "gf".to_owned()),
                ("classification".to_owned(), "INTERNAL".to_owned()),
                ("perspective".to_owned(), "finance".to_owned()),
            ]),
            allowed_principals: vec!["Role::data_owner".to_owned(), "Role::data_consumer".to_owned()],
            required_action: ActionName::parse("Action::BrowseCatalog").unwrap(),
            dataset: DatasetId::parse("data_catalog.assets").unwrap(),
            deep_link_route: "/semantic?metric=aum_gaap".to_owned(),
            drawer_supported: true,
            pin_widget_id: None,
            metadata: SearchDocMetadata::default(),
        }
        .with_dq_score(99);

        // 3. Dark/hidden doc (Bob cannot even discover — zero-leak!)
        let dark_doc = SearchDocument {
            id: "caspian.fees".to_owned(),
            slice_id: SliceId::parse("data_catalog").unwrap(),
            entity_type: "dataset".to_owned(),
            title: "Brokerage Fee Schedule".to_owned(),
            body: "Highly restricted fee schedule and aum fee basis.".to_owned(),
            keywords: vec!["aum".to_owned(), "fees".to_owned()],
            facets: BTreeMap::from([
                ("domain_id".to_owned(), "gf".to_owned()),
                ("classification".to_owned(), "HIGHLY_RESTRICTED".to_owned()),
                ("perspective".to_owned(), "fee_billing".to_owned()),
            ]),
            allowed_principals: vec!["Role::data_owner".to_owned()],
            required_action: ActionName::parse("Action::BrowseDark").unwrap(),
            dataset: DatasetId::parse("markets.fees").unwrap(),
            deep_link_route: "/markets".to_owned(),
            drawer_supported: false,
            pin_widget_id: None,
            metadata: SearchDocMetadata::default(),
        };

        engine.upsert(risk_doc);
        engine.upsert(aum_doc);
        engine.upsert(dark_doc);

        let mut lexicon = SearchLexicon::from_json(
            r#"{
              "homonyms": [{
                "id": "hom-aum",
                "term": "aum",
                "display_label": "AUM",
                "reason": "Choose reporting perspective",
                "senses": [
                  {"id":"s-fin","label":"Finance GAAP","description":"Net GAAP","filter_facet":"perspective","filter_value":"finance"},
                  {"id":"s-risk","label":"Risk Exposure","description":"Gross Risk","filter_facet":"perspective","filter_value":"risk"},
                  {"id":"s-fee","label":"Fee Billing","description":"Fee basis","filter_facet":"perspective","filter_value":"fee_billing"}
                ]
              }]
            }"#,
        )
        .unwrap();
        lexicon.harvest_glossary_term(
            "term-dv01-usd",
            "Dollar Value of One Basis Point (DV01)",
            "ig",
            &["PV01".to_owned()],
            &["DV01".to_owned(), "PV01".to_owned()],
        );

        let bob = Principal::Human(UserId::parse("bob").unwrap());
        let bob_roles = [RoleName::parse("data_consumer").unwrap()];
        let alice = Principal::Human(UserId::parse("alice").unwrap());
        let alice_roles = [RoleName::parse("data_owner").unwrap()];

        // A. Bob searches "PV01" -> synonym expands to DV01 -> discovers am.risk_exposures as RequestAccess!
        let bob_pv01 = engine.search_faceted(
            &FacetedSearchQuery::new("PV01"),
            &bob,
            &bob_roles,
            &[],
            &evaluator,
            &revocations,
            Some(&lexicon),
        );
        assert_eq!(bob_pv01.hits.len(), 1);
        assert_eq!(bob_pv01.hits[0].document.id, "am.risk_exposures");
        assert!(bob_pv01.hits[0].access_posture.is_requestable());
        assert!(
            bob_pv01.hits[0]
                .match_reasons
                .iter()
                .any(|r| matches!(r, MatchReason::GlossarySynonym { .. } | MatchReason::AcronymExpansion { .. }))
        );
        // Zero-leak: HIGHLY_RESTRICTED never appears in Bob's facet buckets!
        assert!(
            !bob_pv01
                .facet_counts
                .get("classification")
                .into_iter()
                .flatten()
                .any(|b| b.value == "HIGHLY_RESTRICTED")
        );

        // B. Alice searches "PV01" -> DirectRead!
        let alice_pv01 = engine.search_faceted(
            &FacetedSearchQuery::new("PV01"),
            &alice,
            &alice_roles,
            &[],
            &evaluator,
            &revocations,
            Some(&lexicon),
        );
        assert_eq!(alice_pv01.hits.len(), 1);
        assert!(alice_pv01.hits[0].access_posture.is_direct_read());

        // C. Bob searches "AUM" -> blended results (2 docs) + zero-leak disambiguation (2 senses; fee_billing hidden!)
        let bob_aum = engine.search_faceted(
            &FacetedSearchQuery::new("AUM"),
            &bob,
            &bob_roles,
            &[],
            &evaluator,
            &revocations,
            Some(&lexicon),
        );
        assert_eq!(bob_aum.total_matched, 2);
        let disambig = bob_aum.disambiguation.expect("AUM triggers homonym prompt");
        assert_eq!(disambig.senses.len(), 2, "fee_billing sense must be zero-leak hidden from Bob");

        // D. Disjunctive faceting: selecting domain_id=ig still reports gf count=1 in domain_id facet!
        let bob_ig = engine.search_faceted(
            &FacetedSearchQuery::new("AUM").with_facet_value("domain_id", "ig"),
            &bob,
            &bob_roles,
            &[],
            &evaluator,
            &revocations,
            Some(&lexicon),
        );
        assert_eq!(bob_ig.total_matched, 1);
        let dom_buckets = bob_ig.facet_counts.get("domain_id").expect("domain_id buckets");
        assert!(dom_buckets.iter().any(|b| b.value == "ig" && b.count == 1));
        assert!(dom_buckets.iter().any(|b| b.value == "gf" && b.count == 1));
    }
}
