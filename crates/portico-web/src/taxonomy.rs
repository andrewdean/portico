//! Portal-level Organizational Data Taxonomy store with dual in-memory,
//! Valkey, and `PostgreSQL` persistence plus the `/api/taxonomy` read endpoint.
//!
//! Enforces the governance hierarchy in both Rust types ([`TaxonomyRoleBinding`])
//! and `PostgreSQL` schema constraints (`CHECK`):
//! - **Data Owners** (`data_owner`) belong strictly at the **Domain** level (`sub_domain_id IS NULL`).
//! - **Data Stewards** (`data_steward`) and **Data SMEs** (`data_sme`) belong strictly at the
//!   **Sub-Domain** level (`sub_domain_id IS NOT NULL`).

use std::sync::{Arc, RwLock};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use portico_core::{
    DomainEntry, DomainScope, DomainTaxonomyRegistry, RoleAssignment, RoleName, SubDomainEntry,
    TaxonomyError, TaxonomyId, TaxonomyRoleBinding,
};
use portico_kernel::{PgBackend, SqlParam, ValkeyBackend};

use crate::handlers::{PageQuery, PortalState, jwt_unauthorized_json};

/// Valkey key storing the serialized portal domain taxonomy snapshot.
pub const VALKEY_TAXONOMY_KEY: &str = "portico:taxonomy:v1";

/// Optional environment variable pointing to a runtime taxonomy JSON file override.
pub const ENV_TAXONOMY_FILE: &str = "PORTICO_TAXONOMY_FILE";

/// `PostgreSQL` schema owning the normalized taxonomy tables.
pub const TAXONOMY_SCHEMA: &str = "portico_kernel";

const CREATE_DOMAINS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.taxonomy_domains (\
    domain_id TEXT PRIMARY KEY, \
    code TEXT NOT NULL, \
    name TEXT NOT NULL, \
    description TEXT NOT NULL DEFAULT '', \
    sort_order INTEGER NOT NULL DEFAULT 0\
)";

const CREATE_SUB_DOMAINS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.taxonomy_sub_domains (\
    sub_domain_id TEXT PRIMARY KEY, \
    domain_id TEXT NOT NULL REFERENCES portico_kernel.taxonomy_domains(domain_id) ON DELETE CASCADE, \
    name TEXT NOT NULL, \
    description TEXT NOT NULL DEFAULT '', \
    sort_order INTEGER NOT NULL DEFAULT 0\
)";

const CREATE_ASSIGNMENTS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.taxonomy_role_assignments (\
    assignment_id TEXT PRIMARY KEY, \
    principal_slug TEXT NOT NULL, \
    display_name TEXT NOT NULL, \
    role TEXT NOT NULL, \
    domain_id TEXT NOT NULL REFERENCES portico_kernel.taxonomy_domains(domain_id) ON DELETE CASCADE, \
    sub_domain_id TEXT NULL REFERENCES portico_kernel.taxonomy_sub_domains(sub_domain_id) ON DELETE CASCADE, \
    CONSTRAINT chk_taxonomy_role_level CHECK (\
        (role = 'data_owner' AND sub_domain_id IS NULL) OR \
        (role IN ('data_steward', 'data_sme') AND sub_domain_id IS NOT NULL) OR \
        (role NOT IN ('data_owner', 'data_steward', 'data_sme'))\
    )\
)";

const UPSERT_DOMAIN_SQL: &str = "\
INSERT INTO portico_kernel.taxonomy_domains (domain_id, code, name, description, sort_order) \
VALUES ($1, $2, $3, $4, $5) \
ON CONFLICT (domain_id) DO UPDATE SET \
    code = EXCLUDED.code, \
    name = EXCLUDED.name, \
    description = EXCLUDED.description, \
    sort_order = EXCLUDED.sort_order";

const UPSERT_SUB_DOMAIN_SQL: &str = "\
INSERT INTO portico_kernel.taxonomy_sub_domains (sub_domain_id, domain_id, name, description, sort_order) \
VALUES ($1, $2, $3, $4, $5) \
ON CONFLICT (sub_domain_id) DO UPDATE SET \
    domain_id = EXCLUDED.domain_id, \
    name = EXCLUDED.name, \
    description = EXCLUDED.description, \
    sort_order = EXCLUDED.sort_order";

const UPSERT_ASSIGNMENT_SQL: &str = "\
INSERT INTO portico_kernel.taxonomy_role_assignments \
    (assignment_id, principal_slug, display_name, role, domain_id, sub_domain_id) \
VALUES ($1, $2, $3, $4, $5, $6) \
ON CONFLICT (assignment_id) DO UPDATE SET \
    principal_slug = EXCLUDED.principal_slug, \
    display_name = EXCLUDED.display_name, \
    role = EXCLUDED.role, \
    domain_id = EXCLUDED.domain_id, \
    sub_domain_id = EXCLUDED.sub_domain_id";

/// Summary counts returned after seeding or replacing the taxonomy store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaxonomyLoadCounts {
    pub domains: usize,
    pub sub_domains: usize,
    pub assignments: usize,
}

/// Thread-safe organizational taxonomy store backed by in-memory `RwLock`,
/// Valkey snapshot caching, and normalized `PostgreSQL` tables.
pub struct PortalTaxonomyStore {
    registry: RwLock<DomainTaxonomyRegistry>,
    valkey: Arc<dyn ValkeyBackend>,
    pg: Arc<dyn PgBackend>,
}

impl PortalTaxonomyStore {
    /// Initializes the store by rehydrating from `PostgreSQL` (if populated),
    /// falling back to Valkey, and applying `PORTICO_TAXONOMY_FILE` if configured.
    #[must_use]
    pub fn initialize(valkey: Arc<dyn ValkeyBackend>, pg: Arc<dyn PgBackend>) -> Self {
        let mut reg = load_from_pg(pg.as_ref()).unwrap_or_default();

        if reg.is_empty()
            && let Ok(Some(raw_snapshot)) = valkey.get(VALKEY_TAXONOMY_KEY)
        {
            let _ = reg.load_json_str(&raw_snapshot);
        }

        let store = Self {
            registry: RwLock::new(reg),
            valkey,
            pg,
        };

        if let Ok(path) = std::env::var(ENV_TAXONOMY_FILE) {
            let trimmed = path.trim();
            if !trimmed.is_empty()
                && let Ok(raw_file) = std::fs::read_to_string(trimmed)
            {
                let _ = store.replace_from_json_and_persist(&raw_file);
            }
        }

        store
    }

    /// Idempotently seeds the store from `raw_json` when empty and persists to Valkey + `PostgreSQL`.
    ///
    /// If the store was already hydrated from `PostgreSQL`, Valkey, or `PORTICO_TAXONOMY_FILE`,
    /// this returns the existing counts without overwriting persisted runtime state.
    ///
    /// # Errors
    /// Returns [`TaxonomyError`] if `raw_json` is invalid or violates role-level placement rules.
    pub fn seed_from_json_and_persist(
        &self,
        raw_json: &str,
    ) -> Result<TaxonomyLoadCounts, TaxonomyError> {
        if !self.is_empty() {
            return Ok(self.counts());
        }
        self.replace_from_json_and_persist(raw_json)
    }

    /// Parses, validates, replaces the in-memory taxonomy, and persists atomically to Valkey + `PostgreSQL`.
    ///
    /// # Errors
    /// Returns [`TaxonomyError`] if `raw_json` fails validation; existing state is left untouched.
    pub fn replace_from_json_and_persist(
        &self,
        raw_json: &str,
    ) -> Result<TaxonomyLoadCounts, TaxonomyError> {
        let mut incoming = DomainTaxonomyRegistry::new();
        incoming.load_json_str(raw_json)?;

        let counts = TaxonomyLoadCounts {
            domains: incoming.domains().len(),
            sub_domains: incoming.all_sub_domains().len(),
            assignments: incoming.assignments().len(),
        };
        let snapshot_json = incoming.to_json_string();
        let sql_stmts = build_pg_upsert_statements(&incoming);

        {
            let mut guard = self.registry.write().expect("taxonomy lock poisoned");
            *guard = incoming;
        }

        let _ = self.valkey.set(VALKEY_TAXONOMY_KEY, &snapshot_json, None);
        let _ = self
            .pg
            .execute_tx(TAXONOMY_SCHEMA, sql_stmts, Vec::new());

        Ok(counts)
    }

    /// Returns `true` when no domains have been loaded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.is_empty()
    }

    /// Returns counts of loaded domains, sub-domains, and role assignments.
    #[must_use]
    pub fn counts(&self) -> TaxonomyLoadCounts {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        TaxonomyLoadCounts {
            domains: guard.domains().len(),
            sub_domains: guard.all_sub_domains().len(),
            assignments: guard.assignments().len(),
        }
    }

    /// Returns a cloned snapshot of the validated [`DomainTaxonomyRegistry`].
    #[must_use]
    pub fn snapshot(&self) -> DomainTaxonomyRegistry {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.clone()
    }

    /// Returns all domains sorted by `(sort_order, name)`.
    #[must_use]
    pub fn domains(&self) -> Vec<DomainEntry> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.domains().into_iter().cloned().collect()
    }

    /// Returns all sub-domains sorted by parent domain order, then `(sort_order, name)`.
    #[must_use]
    pub fn all_sub_domains(&self) -> Vec<SubDomainEntry> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.all_sub_domains().into_iter().cloned().collect()
    }

    /// Returns all sub-domains belonging to `domain_id`.
    #[must_use]
    pub fn sub_domains_for_domain(&self, domain_id: &TaxonomyId) -> Vec<SubDomainEntry> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .sub_domains_for_domain(domain_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Looks up a domain by exact ID, code, or case-insensitive name.
    #[must_use]
    pub fn find_domain(&self, needle: &str) -> Option<DomainEntry> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.find_domain(needle).cloned()
    }

    /// Looks up a sub-domain by exact ID or case-insensitive name.
    #[must_use]
    pub fn find_sub_domain(
        &self,
        needle: &str,
        domain_id: Option<&TaxonomyId>,
    ) -> Option<SubDomainEntry> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.find_sub_domain(needle, domain_id).cloned()
    }

    /// Returns all domain-level `data_owner` assignments for `domain_id`.
    #[must_use]
    pub fn owners_for_domain(&self, domain_id: &TaxonomyId) -> Vec<RoleAssignment> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .owners_for_domain(domain_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Returns all sub-domain `data_steward` assignments for `sub_domain_id`.
    #[must_use]
    pub fn stewards_for_sub_domain(&self, sub_domain_id: &TaxonomyId) -> Vec<RoleAssignment> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .stewards_for_sub_domain(sub_domain_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Returns all sub-domain `data_sme` assignments for `sub_domain_id`.
    #[must_use]
    pub fn smes_for_sub_domain(&self, sub_domain_id: &TaxonomyId) -> Vec<RoleAssignment> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .smes_for_sub_domain(sub_domain_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Returns all taxonomy role assignments for `principal_slug`.
    #[must_use]
    pub fn assignments_for_principal(&self, principal_slug: &str) -> Vec<RoleAssignment> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .assignments_for_principal(principal_slug)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Resolves the [`DomainScope`] for `principal_slug`, falling back to `subject_slug`
    /// (for OBO agents acting on behalf of a human subject).
    #[must_use]
    pub fn scope_for_principal(
        &self,
        principal_slug: &str,
        subject_slug: Option<&str>,
        preferred_roles: &[RoleName],
    ) -> Option<DomainScope> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .scope_for_principal(principal_slug, preferred_roles)
            .or_else(|| {
                subject_slug.and_then(|sub| guard.scope_for_principal(sub, preferred_roles))
            })
    }

    /// Resolves the first [`DomainScope`] assigned to `role` (used for governor persona previews).
    #[must_use]
    pub fn scope_for_role(&self, role: &str) -> Option<DomainScope> {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard.scope_for_role(role)
    }

    /// Returns the primary domain display name from loaded taxonomy data (or `"Enterprise"` if empty).
    #[must_use]
    pub fn default_domain_name(&self) -> String {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .default_domain()
            .map_or_else(|| "Enterprise".to_owned(), |d| d.name.clone())
    }

    /// Returns the primary sub-domain display name from loaded taxonomy data (or `"General"` if empty).
    #[must_use]
    pub fn default_sub_domain_name(&self) -> String {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        guard
            .default_sub_domain()
            .map_or_else(|| "General".to_owned(), |(_, sd)| sd.name.clone())
    }

    /// Serializes the full domain hierarchy (with nested sub-domains and governance role assignments)
    /// into a `serde_json::Value` suitable for REST APIs and UI hydration.
    #[must_use]
    pub fn to_json_value(&self) -> serde_json::Value {
        let guard = self.registry.read().expect("taxonomy lock poisoned");
        let domains_json: Vec<serde_json::Value> = guard
            .domains()
            .into_iter()
            .map(|dom| {
                let owners: Vec<serde_json::Value> = guard
                    .owners_for_domain(&dom.id)
                    .into_iter()
                    .map(|a| {
                        serde_json::json!({
                            "id": a.id,
                            "principal_slug": a.principal_slug,
                            "display_name": a.display_name,
                            "role": a.binding.role_str(),
                        })
                    })
                    .collect();
                let sub_domains: Vec<serde_json::Value> = guard
                    .sub_domains_for_domain(&dom.id)
                    .into_iter()
                    .map(|sd| {
                        let stewards: Vec<serde_json::Value> = guard
                            .stewards_for_sub_domain(&sd.id)
                            .into_iter()
                            .map(|a| {
                                serde_json::json!({
                                    "id": a.id,
                                    "principal_slug": a.principal_slug,
                                    "display_name": a.display_name,
                                    "role": a.binding.role_str(),
                                })
                            })
                            .collect();
                        let smes: Vec<serde_json::Value> = guard
                            .smes_for_sub_domain(&sd.id)
                            .into_iter()
                            .map(|a| {
                                serde_json::json!({
                                    "id": a.id,
                                    "principal_slug": a.principal_slug,
                                    "display_name": a.display_name,
                                    "role": a.binding.role_str(),
                                })
                            })
                            .collect();
                        serde_json::json!({
                            "id": sd.id.as_str(),
                            "domain_id": sd.domain_id.as_str(),
                            "name": sd.name,
                            "description": sd.description,
                            "sort_order": sd.sort_order,
                            "data_stewards": stewards,
                            "data_smes": smes,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "id": dom.id.as_str(),
                    "code": dom.code,
                    "name": dom.name,
                    "description": dom.description,
                    "sort_order": dom.sort_order,
                    "data_owners": owners,
                    "sub_domains": sub_domains,
                })
            })
            .collect();

        let assignments_json: Vec<serde_json::Value> = guard
            .assignments()
            .iter()
            .map(|a| {
                serde_json::json!({
                    "id": a.id,
                    "principal_slug": a.principal_slug,
                    "display_name": a.display_name,
                    "role": a.binding.role_str(),
                    "domain_id": a.binding.domain_id().as_str(),
                    "sub_domain_id": a.binding.sub_domain_id().map(TaxonomyId::as_str),
                    "scope_label": guard
                        .scope_for_binding(&a.binding)
                        .map(|s| s.label()),
                })
            })
            .collect();

        serde_json::json!({
            "counts": {
                "domains": domains_json.len(),
                "sub_domains": guard.all_sub_domains().len(),
                "role_assignments": assignments_json.len(),
            },
            "governance_rules": {
                "data_owner": "domain",
                "data_steward": "sub_domain",
                "data_sme": "sub_domain",
            },
            "domains": domains_json,
            "role_assignments": assignments_json,
        })
    }
}

fn load_from_pg(pg: &dyn PgBackend) -> Option<DomainTaxonomyRegistry> {
    let dom_rows = pg
        .query_rows(
            TAXONOMY_SCHEMA,
            "SELECT domain_id, code, name, description, sort_order FROM portico_kernel.taxonomy_domains ORDER BY sort_order ASC, name ASC",
            &[],
        )
        .ok()?;
    if dom_rows.is_empty() {
        return None;
    }

    let mut reg = DomainTaxonomyRegistry::new();
    for row in dom_rows {
        let id = TaxonomyId::parse(row.first().and_then(Option::as_deref)?).ok()?;
        let code = row
            .get(1)
            .and_then(Option::as_deref)
            .unwrap_or("")
            .to_owned();
        let name = row.get(2).and_then(Option::as_deref)?.to_owned();
        let description = row
            .get(3)
            .and_then(Option::as_deref)
            .unwrap_or("")
            .to_owned();
        let sort_order = row
            .get(4)
            .and_then(Option::as_deref)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        reg.upsert_domain(DomainEntry {
            id,
            code,
            name,
            description,
            sort_order,
        });
    }

    if let Ok(sub_rows) = pg.query_rows(
        TAXONOMY_SCHEMA,
        "SELECT sub_domain_id, domain_id, name, description, sort_order FROM portico_kernel.taxonomy_sub_domains ORDER BY sort_order ASC, name ASC",
        &[],
    ) {
        for row in sub_rows {
            if let (Some(Some(sd_id)), Some(Some(dom_id)), Some(Some(name))) =
                (row.first(), row.get(1), row.get(2))
                && let (Ok(id), Ok(domain_id)) = (TaxonomyId::parse(sd_id), TaxonomyId::parse(dom_id))
            {
                let description = row
                    .get(3)
                    .and_then(Option::as_deref)
                    .unwrap_or("")
                    .to_owned();
                let sort_order = row
                    .get(4)
                    .and_then(Option::as_deref)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let _ = reg.upsert_sub_domain(SubDomainEntry {
                    id,
                    domain_id,
                    name: name.clone(),
                    description,
                    sort_order,
                });
            }
        }
    }

    if let Ok(assign_rows) = pg.query_rows(
        TAXONOMY_SCHEMA,
        "SELECT assignment_id, principal_slug, display_name, role, domain_id, sub_domain_id FROM portico_kernel.taxonomy_role_assignments ORDER BY assignment_id ASC",
        &[],
    ) {
        for row in assign_rows {
            if let (
                Some(Some(id)),
                Some(Some(principal_slug)),
                Some(Some(display_name)),
                Some(Some(role)),
                Some(Some(dom_raw)),
            ) = (row.first(), row.get(1), row.get(2), row.get(3), row.get(4))
                && let Ok(domain_id) = TaxonomyId::parse(dom_raw)
            {
                let sub_domain_id = row
                    .get(5)
                    .and_then(Option::as_deref)
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|s| TaxonomyId::parse(s).ok());
                if let Ok(binding) = TaxonomyRoleBinding::parse(role, domain_id, sub_domain_id) {
                    let _ = reg.upsert_assignment(RoleAssignment {
                        id: id.clone(),
                        principal_slug: principal_slug.clone(),
                        display_name: display_name.clone(),
                        binding,
                    });
                }
            }
        }
    }

    Some(reg)
}

fn build_pg_upsert_statements(reg: &DomainTaxonomyRegistry) -> Vec<(String, Vec<SqlParam>)> {
    let mut stmts: Vec<(String, Vec<SqlParam>)> = Vec::with_capacity(
        3 + reg.domains().len() + reg.all_sub_domains().len() + reg.assignments().len(),
    );
    stmts.push((CREATE_DOMAINS_TABLE_SQL.to_owned(), Vec::new()));
    stmts.push((CREATE_SUB_DOMAINS_TABLE_SQL.to_owned(), Vec::new()));
    stmts.push((CREATE_ASSIGNMENTS_TABLE_SQL.to_owned(), Vec::new()));

    for dom in reg.domains() {
        stmts.push((
            UPSERT_DOMAIN_SQL.to_owned(),
            vec![
                SqlParam::Str(dom.id.as_str().to_owned()),
                SqlParam::Str(dom.code.clone()),
                SqlParam::Str(dom.name.clone()),
                SqlParam::Str(dom.description.clone()),
                SqlParam::Int(i64::from(dom.sort_order)),
            ],
        ));
    }

    for sd in reg.all_sub_domains() {
        stmts.push((
            UPSERT_SUB_DOMAIN_SQL.to_owned(),
            vec![
                SqlParam::Str(sd.id.as_str().to_owned()),
                SqlParam::Str(sd.domain_id.as_str().to_owned()),
                SqlParam::Str(sd.name.clone()),
                SqlParam::Str(sd.description.clone()),
                SqlParam::Int(i64::from(sd.sort_order)),
            ],
        ));
    }

    for a in reg.assignments() {
        let sub_param = match a.binding.sub_domain_id() {
            Some(sd) => SqlParam::Str(sd.as_str().to_owned()),
            None => SqlParam::Null,
        };
        stmts.push((
            UPSERT_ASSIGNMENT_SQL.to_owned(),
            vec![
                SqlParam::Str(a.id.clone()),
                SqlParam::Str(a.principal_slug.clone()),
                SqlParam::Str(a.display_name.clone()),
                SqlParam::Str(a.binding.role_str().to_owned()),
                SqlParam::Str(a.binding.domain_id().as_str().to_owned()),
                sub_param,
            ],
        ));
    }

    stmts
}

/// `GET /api/taxonomy` — returns the live organizational data taxonomy (domains, sub-domains,
/// Data Owners, Data Stewards, Data SMEs) and the caller's resolved organizational scope.
pub async fn api_taxonomy_list(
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
    let mut payload = state.taxonomy().to_json_value();
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("ok".to_owned(), serde_json::json!(true));
        obj.insert(
            "principal".to_owned(),
            serde_json::json!({
                "slug": resolved.principal_slug,
                "display_name": resolved.display_name,
                "scope": resolved.scope.label(),
                "tenant_id": resolved.tenant_id,
            }),
        );
    }
    Json(payload).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use portico_kernel::{InMemoryPgBackend, InMemoryValkeyBackend};

    const SAMPLE_TAXONOMY_JSON: &str = r#"{
      "domains": [
        {
          "id": "ig",
          "code": "IG",
          "name": "Investment Group (IG)",
          "description": "Investment research and execution",
          "sort_order": 1,
          "sub_domains": [
            {
              "id": "ig_equity_analytics",
              "name": "Equity Analytics",
              "description": "Equity models and factors",
              "sort_order": 1
            },
            {
              "id": "ig_market_execution_analytics",
              "name": "Market Execution & Analytics",
              "description": "Venue execution and microstructure",
              "sort_order": 2
            }
          ]
        }
      ],
      "role_assignments": [
        {
          "id": "owner-ig-alice",
          "principal_slug": "alice",
          "display_name": "Alice Chen",
          "role": "data_owner",
          "domain_id": "ig"
        },
        {
          "id": "steward-ig-elena",
          "principal_slug": "elena",
          "display_name": "Elena Park",
          "role": "data_steward",
          "domain_id": "ig",
          "sub_domain_id": "ig_market_execution_analytics"
        },
        {
          "id": "sme-ig-marcus",
          "principal_slug": "marcus",
          "display_name": "Marcus Vance",
          "role": "data_sme",
          "domain_id": "ig",
          "sub_domain_id": "ig_equity_analytics"
        }
      ]
    }"#;

    #[test]
    fn seed_persists_to_in_memory_valkey_and_postgresql_ddl() {
        let valkey = Arc::new(InMemoryValkeyBackend::new());
        let pg = Arc::new(InMemoryPgBackend::new());
        let store = PortalTaxonomyStore::initialize(
            Arc::clone(&valkey) as Arc<dyn ValkeyBackend>,
            Arc::clone(&pg) as Arc<dyn PgBackend>,
        );

        let counts = store
            .seed_from_json_and_persist(SAMPLE_TAXONOMY_JSON)
            .expect("valid taxonomy JSON must seed cleanly");
        assert_eq!(
            counts,
            TaxonomyLoadCounts {
                domains: 1,
                sub_domains: 2,
                assignments: 3,
            }
        );

        // Verify in-memory scope resolution (including OBO fallback to subject slug).
        let owner_roles = vec![RoleName::parse("data_owner").expect("valid role")];
        let alice_scope = store
            .scope_for_principal("alice", None, &owner_roles)
            .expect("alice must resolve to IG domain");
        assert_eq!(alice_scope.label(), "Investment Group (IG)");

        let copilot_scope = store
            .scope_for_principal("copilot", Some("alice"), &owner_roles)
            .expect("OBO agent must inherit subject scope");
        assert_eq!(copilot_scope.label(), "Investment Group (IG)");

        let steward_roles = vec![RoleName::parse("data_steward").expect("valid role")];
        let elena_scope = store
            .scope_for_principal("elena", None, &steward_roles)
            .expect("elena must resolve to sub-domain");
        assert_eq!(
            elena_scope.label(),
            "Investment Group (IG) / Market Execution & Analytics"
        );

        // Verify Valkey snapshot was written and can rehydrate a fresh store instance.
        assert!(
            valkey
                .get(VALKEY_TAXONOMY_KEY)
                .expect("valkey read")
                .is_some()
        );
        let rehydrated = PortalTaxonomyStore::initialize(
            Arc::clone(&valkey) as Arc<dyn ValkeyBackend>,
            Arc::new(InMemoryPgBackend::new()),
        );
        assert_eq!(rehydrated.counts(), counts);

        // Verify PostgreSQL transaction emitted DDL with role-level CHECK constraint + upserts.
        let executed = pg.executed_statements();
        assert_eq!(executed.len(), 3 + 1 + 2 + 3);
        let sql_blob = executed
            .iter()
            .map(|stmt| stmt.sql.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(sql_blob.contains("portico_kernel.taxonomy_domains"));
        assert!(sql_blob.contains("portico_kernel.taxonomy_sub_domains"));
        assert!(sql_blob.contains("portico_kernel.taxonomy_role_assignments"));
        assert!(sql_blob.contains("chk_taxonomy_role_level"));
        assert!(sql_blob.contains("role = 'data_owner' AND sub_domain_id IS NULL"));
        assert!(sql_blob.contains("role IN ('data_steward', 'data_sme') AND sub_domain_id IS NOT NULL"));
    }

    #[test]
    fn rejects_data_owner_at_sub_domain_and_steward_at_domain_level() {
        let valkey = Arc::new(InMemoryValkeyBackend::new());
        let pg = Arc::new(InMemoryPgBackend::new());
        let store = PortalTaxonomyStore::initialize(valkey, pg);

        let bad_owner = r#"{
          "domains": [{
            "id": "ig", "code": "IG", "name": "Investment Group (IG)",
            "sub_domains": [{"id": "ig_eq", "name": "Equity Analytics"}]
          }],
          "role_assignments": [{
            "id": "bad", "principal_slug": "alice", "display_name": "Alice",
            "role": "data_owner", "domain_id": "ig", "sub_domain_id": "ig_eq"
          }]
        }"#;
        assert!(matches!(
            store.seed_from_json_and_persist(bad_owner),
            Err(TaxonomyError::InvalidRoleLevel { .. })
        ));
        assert!(store.is_empty());

        let bad_steward = r#"{
          "domains": [{
            "id": "ig", "code": "IG", "name": "Investment Group (IG)",
            "sub_domains": [{"id": "ig_eq", "name": "Equity Analytics"}]
          }],
          "role_assignments": [{
            "id": "bad", "principal_slug": "elena", "display_name": "Elena",
            "role": "data_steward", "domain_id": "ig"
          }]
        }"#;
        assert!(matches!(
            store.seed_from_json_and_persist(bad_steward),
            Err(TaxonomyError::InvalidRoleLevel { .. })
        ));
        assert!(store.is_empty());
    }
}
