use std::collections::BTreeSet;
use std::sync::Arc;

use portico_core::{CedarEvaluator, RevocationStore};
use portico_kernel::{HybridSearchEngine, SearchBackend, SearchDocument, SearchQuery};
use serde::Serialize;

use crate::principal::ResolvedPrincipal;

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub id: String,
    pub entity_type: String,
    pub title: String,
    pub description: String,
    pub classification: String,
    pub rrf_score: f64,
    pub dense_score: f64,
    pub sparse_score: f64,
    pub deep_link_route: String,
    pub drawer_supported: bool,
    pub drawer_summary: String,
    pub pin_widget_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FacetBucket {
    pub key: String,
    pub label: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResponse {
    pub query: String,
    pub facet: String,
    pub principal: String,
    pub acl_filter_json: String,
    pub total_accessible: usize,
    pub facets: Vec<FacetBucket>,
    pub hits: Vec<SearchHit>,
}

fn facet_label(key: &str) -> String {
    match key {
        "dataset" => "Datasets".to_owned(),
        "access_request" => "Access Requests".to_owned(),
        "policy" => "Cedar Policies".to_owned(),
        other => other
            .split(['_', '-'])
            .filter(|part| !part.is_empty())
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => {
                        let mut word = first.to_uppercase().to_string();
                        word.push_str(chars.as_str());
                        word
                    }
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Executes portal-wide hybrid dense/sparse RRF search directly via `portico_kernel::HybridSearchEngine`
/// backed by an in-memory `SearchBackend`.
pub fn execute_hybrid_search(
    evaluator: &CedarEvaluator,
    revocations: &RevocationStore,
    resolved: &ResolvedPrincipal,
    documents: Vec<SearchDocument>,
    query: &str,
    facet_filter: &str,
) -> SearchResponse {
    execute_hybrid_search_with_backend(
        Arc::new(portico_kernel::InMemorySearchBackend::new()),
        evaluator,
        revocations,
        resolved,
        documents,
        query,
        facet_filter,
    )
}

/// Executes portal-wide hybrid dense/sparse RRF search using a pluggable `SearchBackend`
/// (e.g., `QdrantSearchBackend` when `QDRANT_URL` is set, or `InMemorySearchBackend`).
pub fn execute_hybrid_search_with_backend(
    backend: Arc<dyn SearchBackend>,
    evaluator: &CedarEvaluator,
    revocations: &RevocationStore,
    resolved: &ResolvedPrincipal,
    documents: Vec<SearchDocument>,
    query: &str,
    facet_filter: &str,
) -> SearchResponse {
    let engine = HybridSearchEngine::new(backend);
    for doc in documents {
        engine.upsert(doc);
    }

    let mut search_query =
        SearchQuery::new(query.trim()).with_limit(crate::constants::DEFAULT_PORTAL_SEARCH_LIMIT);
    if !facet_filter.is_empty() && facet_filter != "all" {
        search_query = search_query.with_facet_filter("entity_type", facet_filter);
    }

    let result = engine.search(
        &search_query,
        &resolved.principal,
        &resolved.subject_roles,
        &resolved.agent_roles,
        evaluator,
        revocations,
    );

    let entity_buckets = result.facet_counts.get("entity_type");
    let mut facet_keys: Vec<String> = vec![
        "dataset".to_owned(),
        "access_request".to_owned(),
        "policy".to_owned(),
    ];
    let mut seen: BTreeSet<String> = facet_keys.iter().cloned().collect();
    if let Some(buckets) = entity_buckets {
        for b in buckets {
            if seen.insert(b.value.clone()) {
                facet_keys.push(b.value.clone());
            }
        }
    }

    let facets = facet_keys
        .into_iter()
        .map(|key| {
            let count = entity_buckets
                .and_then(|buckets| buckets.iter().find(|b| b.value == key))
                .map_or(0, |b| b.count);
            let label = facet_label(&key);
            FacetBucket { key, label, count }
        })
        .collect();

    let hits = result
        .hits
        .into_iter()
        .map(|h| {
            let classification = h
                .document
                .facets
                .get("classification")
                .cloned()
                .unwrap_or_default();
            let drawer_summary = h
                .document
                .facets
                .get("drawer_summary")
                .cloned()
                .unwrap_or_else(|| h.document.body.clone());
            SearchHit {
                id: h.document.id,
                entity_type: h.document.entity_type,
                title: h.document.title,
                description: h.document.body,
                classification,
                rrf_score: (h.rrf_score * 10_000.0).round() / 10_000.0,
                dense_score: (h.dense_score * 100.0).round() / 100.0,
                sparse_score: (h.sparse_score * 100.0).round() / 100.0,
                deep_link_route: h.document.deep_link_route,
                drawer_supported: h.document.drawer_supported,
                drawer_summary,
                pin_widget_id: h.document.pin_widget_id,
            }
        })
        .collect();

    let acl_filter_json = serde_json::json!({
        "engine": "portico_kernel::HybridSearchEngine",
        "collection": portico_kernel::QDRANT_COLLECTION_NAME,
        "allowed_principals": result.acl_filter_summary,
    })
    .to_string();

    SearchResponse {
        query: result.query,
        facet: if facet_filter.is_empty() {
            "all".to_owned()
        } else {
            facet_filter.to_owned()
        },
        principal: resolved.principal_slug.clone(),
        acl_filter_json,
        total_accessible: result.total_accessible,
        facets,
        hits,
    }
}
