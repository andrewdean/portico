//! Domain-neutral Organizational Data Taxonomy & Governance Role Assignment Registry.
//!
//! Enforces strict two-tier governance placement invariants via parse-don't-validate ADTs:
//! - **Data Owners** belong strictly at the **Domain** level (`sub_domain_id` is forbidden).
//! - **Data Stewards** and **Data SMEs** belong strictly at the **Sub-Domain** level
//!   (`sub_domain_id` is required and must belong to the declared `domain_id`).
//! - **Data Consumers** may be scoped at either the Domain or Sub-Domain level.

use std::collections::BTreeMap;
use std::fmt;

use crate::json::JsonValue;
use crate::types::{DomainScope, RoleName};

/// Maximum length for a validated [`TaxonomyId`].
pub const MAX_TAXONOMY_ID_LEN: usize = 64;

/// Validated lowercase identifier for a taxonomy domain or sub-domain (`[a-z0-9_-]+`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaxonomyId(String);

impl TaxonomyId {
    /// Parses and validates a taxonomy identifier.
    ///
    /// # Errors
    /// Returns [`TaxonomyError::InvalidId`] if empty, longer than [`MAX_TAXONOMY_ID_LEN`],
    /// or containing characters outside ASCII lowercase alphanumeric, `-`, and `_`.
    pub fn parse(raw: &str) -> Result<Self, TaxonomyError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_TAXONOMY_ID_LEN {
            return Err(TaxonomyError::InvalidId {
                value: raw.to_owned(),
                reason: "must be 1..=64 ASCII characters",
            });
        }
        let valid_chars = trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid_chars {
            return Err(TaxonomyError::InvalidId {
                value: raw.to_owned(),
                reason: "must contain only lowercase ASCII letters, digits, '-' or '_'",
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TaxonomyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors produced while parsing or validating organizational taxonomy data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaxonomyError {
    /// Malformed domain or sub-domain identifier.
    InvalidId { value: String, reason: &'static str },
    /// Malformed or incomplete JSON document.
    InvalidJson(String),
    /// Duplicate domain identifier.
    DuplicateDomain(String),
    /// Duplicate sub-domain identifier.
    DuplicateSubDomain(String),
    /// Reference to a domain ID that does not exist in the taxonomy.
    UnknownDomain(String),
    /// Reference to a sub-domain ID that does not exist in the taxonomy.
    UnknownSubDomain(String),
    /// Sub-domain does not belong to the declared parent domain.
    SubDomainMismatch {
        domain_id: String,
        sub_domain_id: String,
        actual_domain_id: String,
    },
    /// Violation of governance role placement (Owner = Domain only; Steward/SME = Sub-Domain only).
    InvalidRoleLevel { role: String, detail: String },
}

impl fmt::Display for TaxonomyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId { value, reason } => {
                write!(f, "invalid taxonomy id '{value}': {reason}")
            }
            Self::InvalidJson(msg) => write!(f, "invalid taxonomy JSON: {msg}"),
            Self::DuplicateDomain(id) => write!(f, "duplicate taxonomy domain id '{id}'"),
            Self::DuplicateSubDomain(id) => write!(f, "duplicate taxonomy sub-domain id '{id}'"),
            Self::UnknownDomain(id) => write!(f, "unknown taxonomy domain id '{id}'"),
            Self::UnknownSubDomain(id) => write!(f, "unknown taxonomy sub-domain id '{id}'"),
            Self::SubDomainMismatch {
                domain_id,
                sub_domain_id,
                actual_domain_id,
            } => write!(
                f,
                "sub-domain '{sub_domain_id}' belongs to domain '{actual_domain_id}', not '{domain_id}'"
            ),
            Self::InvalidRoleLevel { role, detail } => {
                write!(f, "invalid taxonomy placement for role '{role}': {detail}")
            }
        }
    }
}

impl std::error::Error for TaxonomyError {}

/// Top-level organizational data domain (e.g. `Investment Group (IG)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEntry {
    pub id: TaxonomyId,
    pub code: String,
    pub name: String,
    pub description: String,
    pub sort_order: u32,
}

/// Sub-domain nested under a parent [`DomainEntry`] (e.g. `Market Execution & Analytics`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubDomainEntry {
    pub id: TaxonomyId,
    pub domain_id: TaxonomyId,
    pub name: String,
    pub description: String,
    pub sort_order: u32,
}

/// Type-safe governance role placement enforcing domain vs. sub-domain hierarchy:
/// - `DataOwner` belongs strictly at the **Domain** level.
/// - `DataSteward` and `DataSme` belong strictly at the **Sub-Domain** level.
/// - `DataConsumer` may be scoped at either the Domain or Sub-Domain level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaxonomyRoleBinding {
    DataOwner {
        domain_id: TaxonomyId,
    },
    DataSteward {
        domain_id: TaxonomyId,
        sub_domain_id: TaxonomyId,
    },
    DataSme {
        domain_id: TaxonomyId,
        sub_domain_id: TaxonomyId,
    },
    DataConsumer {
        domain_id: TaxonomyId,
        sub_domain_id: Option<TaxonomyId>,
    },
    /// Any custom data-defined non-governance role (e.g. `portal_engineer`, `data_operations`)
    /// scoped at either the domain or sub-domain level.
    ScopedRole {
        role: RoleName,
        domain_id: TaxonomyId,
        sub_domain_id: Option<TaxonomyId>,
    },
}

impl TaxonomyRoleBinding {
    /// Parses a `(role, domain_id, sub_domain_id)` tuple, enforcing the domain/sub-domain invariant.
    ///
    /// # Errors
    /// Returns [`TaxonomyError::InvalidRoleLevel`] if `data_owner` supplies a `sub_domain_id`,
    /// or if `data_steward` / `data_sme` omits `sub_domain_id`, or if `role` is invalid.
    pub fn parse(
        role: &str,
        domain_id: TaxonomyId,
        sub_domain_id: Option<TaxonomyId>,
    ) -> Result<Self, TaxonomyError> {
        match role.trim().to_ascii_lowercase().as_str() {
            "data_owner" => match sub_domain_id {
                None => Ok(Self::DataOwner { domain_id }),
                Some(sd) => Err(TaxonomyError::InvalidRoleLevel {
                    role: "data_owner".to_owned(),
                    detail: format!(
                        "Data Owners belong strictly at the domain level; unexpected sub_domain_id '{}'",
                        sd.as_str()
                    ),
                }),
            },
            "data_steward" => match sub_domain_id {
                Some(sub_domain_id) => Ok(Self::DataSteward {
                    domain_id,
                    sub_domain_id,
                }),
                None => Err(TaxonomyError::InvalidRoleLevel {
                    role: "data_steward".to_owned(),
                    detail: "Data Stewards belong strictly at the sub-domain level; sub_domain_id is required".to_owned(),
                }),
            },
            "data_sme" => match sub_domain_id {
                Some(sub_domain_id) => Ok(Self::DataSme {
                    domain_id,
                    sub_domain_id,
                }),
                None => Err(TaxonomyError::InvalidRoleLevel {
                    role: "data_sme".to_owned(),
                    detail: "Data SMEs belong strictly at the sub-domain level; sub_domain_id is required".to_owned(),
                }),
            },
            "data_consumer" => Ok(Self::DataConsumer {
                domain_id,
                sub_domain_id,
            }),
            other => {
                let parsed_role = RoleName::parse(other).map_err(|_| TaxonomyError::InvalidRoleLevel {
                    role: other.to_owned(),
                    detail: "role must be a valid lowercase Cedar role identifier".to_owned(),
                })?;
                Ok(Self::ScopedRole {
                    role: parsed_role,
                    domain_id,
                    sub_domain_id,
                })
            }
        }
    }

    /// Canonical Cedar role name string for this binding.
    #[must_use]
    pub fn role_str(&self) -> &str {
        match self {
            Self::DataOwner { .. } => "data_owner",
            Self::DataSteward { .. } => "data_steward",
            Self::DataSme { .. } => "data_sme",
            Self::DataConsumer { .. } => "data_consumer",
            Self::ScopedRole { role, .. } => role.as_str(),
        }
    }

    /// Parent domain ID for this binding.
    #[must_use]
    pub const fn domain_id(&self) -> &TaxonomyId {
        match self {
            Self::DataOwner { domain_id }
            | Self::DataSteward { domain_id, .. }
            | Self::DataSme { domain_id, .. }
            | Self::DataConsumer { domain_id, .. }
            | Self::ScopedRole { domain_id, .. } => domain_id,
        }
    }

    /// Sub-domain ID when this binding is at the sub-domain level.
    #[must_use]
    pub const fn sub_domain_id(&self) -> Option<&TaxonomyId> {
        match self {
            Self::DataOwner { .. } => None,
            Self::DataSteward { sub_domain_id, .. } | Self::DataSme { sub_domain_id, .. } => {
                Some(sub_domain_id)
            }
            Self::DataConsumer { sub_domain_id, .. } | Self::ScopedRole { sub_domain_id, .. } => {
                sub_domain_id.as_ref()
            }
        }
    }
}

/// Assignment binding a principal to a domain or sub-domain governance role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleAssignment {
    pub id: String,
    pub principal_slug: String,
    pub display_name: String,
    pub binding: TaxonomyRoleBinding,
}

/// Validated, in-memory organizational taxonomy registry holding domains, sub-domains,
/// and principal role assignments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainTaxonomyRegistry {
    domains: BTreeMap<TaxonomyId, DomainEntry>,
    sub_domains: BTreeMap<TaxonomyId, SubDomainEntry>,
    assignments: Vec<RoleAssignment>,
}

impl DomainTaxonomyRegistry {
    /// Creates an empty taxonomy registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when no domains have been loaded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Upserts a validated [`DomainEntry`].
    pub fn upsert_domain(&mut self, domain: DomainEntry) {
        self.domains.insert(domain.id.clone(), domain);
    }

    /// Upserts a validated [`SubDomainEntry`], ensuring its parent domain exists.
    ///
    /// # Errors
    /// Returns [`TaxonomyError::UnknownDomain`] if `sub_domain.domain_id` is not registered.
    pub fn upsert_sub_domain(&mut self, sub_domain: SubDomainEntry) -> Result<(), TaxonomyError> {
        if !self.domains.contains_key(&sub_domain.domain_id) {
            return Err(TaxonomyError::UnknownDomain(
                sub_domain.domain_id.as_str().to_owned(),
            ));
        }
        self.sub_domains.insert(sub_domain.id.clone(), sub_domain);
        Ok(())
    }

    /// Upserts a [`RoleAssignment`] after validating all domain & sub-domain references.
    ///
    /// # Errors
    /// Returns an error if the referenced domain/sub-domain does not exist or mismatches.
    pub fn upsert_assignment(&mut self, assignment: RoleAssignment) -> Result<(), TaxonomyError> {
        let dom_id = assignment.binding.domain_id();
        if !self.domains.contains_key(dom_id) {
            return Err(TaxonomyError::UnknownDomain(dom_id.as_str().to_owned()));
        }
        if let Some(sd_id) = assignment.binding.sub_domain_id() {
            let sd = self
                .sub_domains
                .get(sd_id)
                .ok_or_else(|| TaxonomyError::UnknownSubDomain(sd_id.as_str().to_owned()))?;
            if &sd.domain_id != dom_id {
                return Err(TaxonomyError::SubDomainMismatch {
                    domain_id: dom_id.as_str().to_owned(),
                    sub_domain_id: sd_id.as_str().to_owned(),
                    actual_domain_id: sd.domain_id.as_str().to_owned(),
                });
            }
        }
        if let Some(existing) = self.assignments.iter_mut().find(|a| a.id == assignment.id) {
            *existing = assignment;
        } else {
            self.assignments.push(assignment);
        }
        Ok(())
    }

    /// Returns all domains sorted by `(sort_order, name)`.
    #[must_use]
    pub fn domains(&self) -> Vec<&DomainEntry> {
        let mut list: Vec<&DomainEntry> = self.domains.values().collect();
        list.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then_with(|| a.name.cmp(&b.name)));
        list
    }

    /// Returns all sub-domains sorted by `(domain sort_order, sub_domain sort_order, name)`.
    #[must_use]
    pub fn all_sub_domains(&self) -> Vec<&SubDomainEntry> {
        let mut list: Vec<&SubDomainEntry> = self.sub_domains.values().collect();
        list.sort_by(|a, b| {
            let da = self.domains.get(&a.domain_id).map_or(u32::MAX, |d| d.sort_order);
            let db = self.domains.get(&b.domain_id).map_or(u32::MAX, |d| d.sort_order);
            da.cmp(&db)
                .then_with(|| a.sort_order.cmp(&b.sort_order))
                .then_with(|| a.name.cmp(&b.name))
        });
        list
    }

    /// Returns all sub-domains belonging to `domain_id`, sorted by `(sort_order, name)`.
    #[must_use]
    pub fn sub_domains_for_domain(&self, domain_id: &TaxonomyId) -> Vec<&SubDomainEntry> {
        let mut list: Vec<&SubDomainEntry> = self
            .sub_domains
            .values()
            .filter(|sd| &sd.domain_id == domain_id)
            .collect();
        list.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then_with(|| a.name.cmp(&b.name)));
        list
    }

    /// Returns all role assignments in insertion/canonical order.
    #[must_use]
    pub fn assignments(&self) -> &[RoleAssignment] {
        &self.assignments
    }

    /// Looks up a domain by exact ID, code, or case-insensitive name.
    #[must_use]
    pub fn find_domain(&self, needle: &str) -> Option<&DomainEntry> {
        let trimmed = needle.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.domains.values().find(|d| {
            d.id.as_str().eq_ignore_ascii_case(trimmed)
                || d.name.eq_ignore_ascii_case(trimmed)
                || d.code.eq_ignore_ascii_case(trimmed)
        })
    }

    /// Looks up a sub-domain by exact ID or case-insensitive name (optionally scoped to a domain).
    #[must_use]
    pub fn find_sub_domain(
        &self,
        needle: &str,
        domain_id: Option<&TaxonomyId>,
    ) -> Option<&SubDomainEntry> {
        let trimmed = needle.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.sub_domains.values().find(|sd| {
            let dom_ok = domain_id.is_none_or(|d| &sd.domain_id == d);
            dom_ok
                && (sd.id.as_str().eq_ignore_ascii_case(trimmed)
                    || sd.name.eq_ignore_ascii_case(trimmed))
        })
    }

    /// Returns the first domain by `sort_order`.
    #[must_use]
    pub fn default_domain(&self) -> Option<&DomainEntry> {
        self.domains().into_iter().next()
    }

    /// Returns the first `(DomainEntry, SubDomainEntry)` pair by `sort_order`.
    #[must_use]
    pub fn default_sub_domain(&self) -> Option<(&DomainEntry, &SubDomainEntry)> {
        let domain = self.default_domain()?;
        let sub = self.sub_domains_for_domain(&domain.id).into_iter().next()?;
        Some((domain, sub))
    }

    /// Returns all domain-level `data_owner` assignments for `domain_id`.
    #[must_use]
    pub fn owners_for_domain(&self, domain_id: &TaxonomyId) -> Vec<&RoleAssignment> {
        self.assignments
            .iter()
            .filter(|a| matches!(&a.binding, TaxonomyRoleBinding::DataOwner { domain_id: d } if d == domain_id))
            .collect()
    }

    /// Returns all sub-domain `data_steward` assignments for `sub_domain_id`.
    #[must_use]
    pub fn stewards_for_sub_domain(&self, sub_domain_id: &TaxonomyId) -> Vec<&RoleAssignment> {
        self.assignments
            .iter()
            .filter(|a| {
                matches!(
                    &a.binding,
                    TaxonomyRoleBinding::DataSteward { sub_domain_id: sd, .. } if sd == sub_domain_id
                )
            })
            .collect()
    }

    /// Returns all sub-domain `data_sme` assignments for `sub_domain_id`.
    #[must_use]
    pub fn smes_for_sub_domain(&self, sub_domain_id: &TaxonomyId) -> Vec<&RoleAssignment> {
        self.assignments
            .iter()
            .filter(|a| {
                matches!(
                    &a.binding,
                    TaxonomyRoleBinding::DataSme { sub_domain_id: sd, .. } if sd == sub_domain_id
                )
            })
            .collect()
    }

    /// Returns all taxonomy role assignments for `principal_slug` (case-insensitive).
    #[must_use]
    pub fn assignments_for_principal(&self, principal_slug: &str) -> Vec<&RoleAssignment> {
        self.assignments
            .iter()
            .filter(|a| a.principal_slug.eq_ignore_ascii_case(principal_slug))
            .collect()
    }

    /// Resolves the [`DomainScope`] for `principal_slug` (preferring an assignment whose role
    /// matches one of `preferred_roles`).
    #[must_use]
    pub fn scope_for_principal(
        &self,
        principal_slug: &str,
        preferred_roles: &[RoleName],
    ) -> Option<DomainScope> {
        let matching = self.assignments_for_principal(principal_slug);
        if matching.is_empty() {
            return None;
        }
        let chosen = matching
            .iter()
            .copied()
            .find(|a| {
                preferred_roles
                    .iter()
                    .any(|r| r.as_str().eq_ignore_ascii_case(a.binding.role_str()))
            })
            .or_else(|| matching.first().copied())?;
        self.scope_for_binding(&chosen.binding)
    }

    /// Resolves the first [`DomainScope`] assigned to `role` (used for governor persona previews).
    #[must_use]
    pub fn scope_for_role(&self, role: &str) -> Option<DomainScope> {
        let found = self
            .assignments
            .iter()
            .find(|a| a.binding.role_str().eq_ignore_ascii_case(role))?;
        self.scope_for_binding(&found.binding)
    }

    /// Converts a [`TaxonomyRoleBinding`] into a displayable [`DomainScope`].
    #[must_use]
    pub fn scope_for_binding(&self, binding: &TaxonomyRoleBinding) -> Option<DomainScope> {
        let domain = self.domains.get(binding.domain_id())?;
        match binding.sub_domain_id() {
            None => Some(DomainScope::Domain {
                domain: domain.name.clone(),
            }),
            Some(sd_id) => {
                let sd = self.sub_domains.get(sd_id)?;
                Some(DomainScope::SubDomain {
                    domain: domain.name.clone(),
                    sub_domain: sd.name.clone(),
                })
            }
        }
    }

    /// Parses and loads a full taxonomy JSON document, validating every domain, sub-domain,
    /// and governance role placement invariant atomically before replacing internal state.
    ///
    /// # Errors
    /// Returns [`TaxonomyError`] if the JSON is malformed or violates any taxonomy invariant.
    pub fn load_json_str(&mut self, raw: &str) -> Result<(), TaxonomyError> {
        let root =
            JsonValue::parse(raw).map_err(|e| TaxonomyError::InvalidJson(e.to_string()))?;
        let parsed = Self::from_json_value(&root)?;
        *self = parsed;
        Ok(())
    }

    /// Parses a [`DomainTaxonomyRegistry`] from a [`JsonValue`].
    ///
    /// # Errors
    /// Returns [`TaxonomyError`] on invalid schema, duplicate IDs, dangling references,
    /// or illegal role placement.
    #[allow(clippy::too_many_lines)]
    pub fn from_json_value(root: &JsonValue) -> Result<Self, TaxonomyError> {
        let mut reg = Self::new();

        let root_obj = root
            .as_object()
            .ok_or_else(|| TaxonomyError::InvalidJson("root must be a JSON object".to_owned()))?;
        let domains_arr = root_obj
            .get("domains")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| TaxonomyError::InvalidJson("missing 'domains' array".to_owned()))?;

        for (dom_idx, dom_val) in domains_arr.iter().enumerate() {
            let dom_obj = dom_val.as_object().ok_or_else(|| {
                TaxonomyError::InvalidJson(format!("domains[{dom_idx}] must be an object"))
            })?;
            let id_raw = dom_obj
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    TaxonomyError::InvalidJson(format!("domains[{dom_idx}] missing 'id'"))
                })?;
            let id = TaxonomyId::parse(id_raw)?;
            if reg.domains.contains_key(&id) {
                return Err(TaxonomyError::DuplicateDomain(id.as_str().to_owned()));
            }
            let code = dom_obj
                .get("code")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let name = dom_obj
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    TaxonomyError::InvalidJson(format!("domains[{dom_idx}] missing 'name'"))
                })?
                .trim()
                .to_owned();
            if name.is_empty() {
                return Err(TaxonomyError::InvalidJson(format!(
                    "domains[{dom_idx}] has empty 'name'"
                )));
            }
            let description = dom_obj
                .get("description")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let sort_order = dom_obj
                .get("sort_order")
                .and_then(JsonValue::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or_else(|| u32::try_from(dom_idx + 1).unwrap_or(u32::MAX));

            reg.upsert_domain(DomainEntry {
                id: id.clone(),
                code,
                name,
                description,
                sort_order,
            });

            if let Some(subs) = dom_obj.get("sub_domains").and_then(JsonValue::as_array) {
                for (sub_idx, sub_val) in subs.iter().enumerate() {
                    let sub_obj = sub_val.as_object().ok_or_else(|| {
                        TaxonomyError::InvalidJson(format!(
                            "domains[{dom_idx}].sub_domains[{sub_idx}] must be an object"
                        ))
                    })?;
                    let sub_id_raw = sub_obj
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            TaxonomyError::InvalidJson(format!(
                                "domains[{dom_idx}].sub_domains[{sub_idx}] missing 'id'"
                            ))
                        })?;
                    let sub_id = TaxonomyId::parse(sub_id_raw)?;
                    if reg.sub_domains.contains_key(&sub_id) {
                        return Err(TaxonomyError::DuplicateSubDomain(
                            sub_id.as_str().to_owned(),
                        ));
                    }
                    let sub_name = sub_obj
                        .get("name")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            TaxonomyError::InvalidJson(format!(
                                "domains[{dom_idx}].sub_domains[{sub_idx}] missing 'name'"
                            ))
                        })?
                        .trim()
                        .to_owned();
                    if sub_name.is_empty() {
                        return Err(TaxonomyError::InvalidJson(format!(
                            "domains[{dom_idx}].sub_domains[{sub_idx}] has empty 'name'"
                        )));
                    }
                    let sub_desc = sub_obj
                        .get("description")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    let sub_order = sub_obj
                        .get("sort_order")
                        .and_then(JsonValue::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or_else(|| u32::try_from(sub_idx + 1).unwrap_or(u32::MAX));

                    reg.upsert_sub_domain(SubDomainEntry {
                        id: sub_id,
                        domain_id: id.clone(),
                        name: sub_name,
                        description: sub_desc,
                        sort_order: sub_order,
                    })?;
                }
            }
        }

        if let Some(assignments_arr) = root_obj
            .get("role_assignments")
            .and_then(JsonValue::as_array)
        {
            for (idx, a_val) in assignments_arr.iter().enumerate() {
                let a_obj = a_val.as_object().ok_or_else(|| {
                    TaxonomyError::InvalidJson(format!("role_assignments[{idx}] must be an object"))
                })?;
                let principal_slug = a_obj
                    .get("principal_slug")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        TaxonomyError::InvalidJson(format!(
                            "role_assignments[{idx}] missing 'principal_slug'"
                        ))
                    })?
                    .trim()
                    .to_owned();
                let display_name = a_obj
                    .get("display_name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(&principal_slug)
                    .trim()
                    .to_owned();
                let role = a_obj
                    .get("role")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        TaxonomyError::InvalidJson(format!(
                            "role_assignments[{idx}] missing 'role'"
                        ))
                    })?;
                let dom_raw = a_obj
                    .get("domain_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        TaxonomyError::InvalidJson(format!(
                            "role_assignments[{idx}] missing 'domain_id'"
                        ))
                    })?;
                let domain_id = TaxonomyId::parse(dom_raw)?;
                let sub_domain_id = match a_obj.get("sub_domain_id") {
                    None | Some(JsonValue::Null) => None,
                    Some(v) => {
                        let s = v.as_str().ok_or_else(|| {
                            TaxonomyError::InvalidJson(format!(
                                "role_assignments[{idx}].sub_domain_id must be a string or null"
                            ))
                        })?;
                        if s.trim().is_empty() {
                            None
                        } else {
                            Some(TaxonomyId::parse(s)?)
                        }
                    }
                };
                let binding = TaxonomyRoleBinding::parse(role, domain_id, sub_domain_id)?;
                let id = a_obj
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || {
                            format!(
                                "{}:{}:{}:{}",
                                principal_slug,
                                binding.role_str(),
                                binding.domain_id().as_str(),
                                binding
                                    .sub_domain_id()
                                    .map_or("domain", TaxonomyId::as_str),
                            )
                        },
                        str::to_owned,
                    );
                reg.upsert_assignment(RoleAssignment {
                    id,
                    principal_slug,
                    display_name,
                    binding,
                })?;
            }
        }

        Ok(reg)
    }

    /// Serializes the full taxonomy registry into a canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let domains_json: Vec<JsonValue> = self
            .domains()
            .into_iter()
            .map(|d| {
                let subs_json: Vec<JsonValue> = self
                    .sub_domains_for_domain(&d.id)
                    .into_iter()
                    .map(|sd| {
                        let mut obj = BTreeMap::new();
                        obj.insert("id".to_owned(), JsonValue::String(sd.id.as_str().to_owned()));
                        obj.insert("name".to_owned(), JsonValue::String(sd.name.clone()));
                        obj.insert(
                            "description".to_owned(),
                            JsonValue::String(sd.description.clone()),
                        );
                        obj.insert("sort_order".to_owned(), JsonValue::Number(f64::from(sd.sort_order)));
                        JsonValue::Object(obj)
                    })
                    .collect();

                let mut obj = BTreeMap::new();
                obj.insert("id".to_owned(), JsonValue::String(d.id.as_str().to_owned()));
                obj.insert("code".to_owned(), JsonValue::String(d.code.clone()));
                obj.insert("name".to_owned(), JsonValue::String(d.name.clone()));
                obj.insert(
                    "description".to_owned(),
                    JsonValue::String(d.description.clone()),
                );
                obj.insert("sort_order".to_owned(), JsonValue::Number(f64::from(d.sort_order)));
                obj.insert("sub_domains".to_owned(), JsonValue::Array(subs_json));
                JsonValue::Object(obj)
            })
            .collect();

        let assignments_json: Vec<JsonValue> = self
            .assignments
            .iter()
            .map(|a| {
                let mut obj = BTreeMap::new();
                obj.insert("id".to_owned(), JsonValue::String(a.id.clone()));
                obj.insert(
                    "principal_slug".to_owned(),
                    JsonValue::String(a.principal_slug.clone()),
                );
                obj.insert(
                    "display_name".to_owned(),
                    JsonValue::String(a.display_name.clone()),
                );
                obj.insert(
                    "role".to_owned(),
                    JsonValue::String(a.binding.role_str().to_owned()),
                );
                obj.insert(
                    "domain_id".to_owned(),
                    JsonValue::String(a.binding.domain_id().as_str().to_owned()),
                );
                obj.insert(
                    "sub_domain_id".to_owned(),
                    a.binding
                        .sub_domain_id()
                        .map_or(JsonValue::Null, |sd| JsonValue::String(sd.as_str().to_owned())),
                );
                JsonValue::Object(obj)
            })
            .collect();

        let mut root = BTreeMap::new();
        root.insert("schema_version".to_owned(), JsonValue::String("1.0".to_owned()));
        root.insert("domains".to_owned(), JsonValue::Array(domains_json));
        root.insert(
            "role_assignments".to_owned(),
            JsonValue::Array(assignments_json),
        );
        JsonValue::Object(root)
    }

    /// Serializes the full taxonomy registry into a compact JSON string.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_compact_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TAXONOMY: &str = r#"{
      "schema_version": "1.0",
      "domains": [
        {
          "id": "ig",
          "code": "IG",
          "name": "Investment Group (IG)",
          "description": "Research, portfolio construction, and market execution analytics.",
          "sort_order": 1,
          "sub_domains": [
            { "id": "ig_market_execution_analytics", "name": "Market Execution & Analytics", "sort_order": 1 },
            { "id": "ig_equity_analytics", "name": "Equity Analytics", "sort_order": 2 }
          ]
        }
      ],
      "role_assignments": [
        { "principal_slug": "alice", "display_name": "Alice Chen", "role": "data_owner", "domain_id": "ig", "sub_domain_id": null },
        { "principal_slug": "elena", "display_name": "Elena Park", "role": "data_steward", "domain_id": "ig", "sub_domain_id": "ig_market_execution_analytics" },
        { "principal_slug": "marcus", "display_name": "Marcus Vance", "role": "data_sme", "domain_id": "ig", "sub_domain_id": "ig_equity_analytics" }
      ]
    }"#;

    #[test]
    fn parses_round_trips_and_derives_domain_and_sub_domain_scopes() {
        let mut reg = DomainTaxonomyRegistry::new();
        reg.load_json_str(SAMPLE_TAXONOMY)
            .expect("valid taxonomy JSON parses");

        assert_eq!(reg.domains().len(), 1);
        assert_eq!(reg.all_sub_domains().len(), 2);

        let owner_roles = [RoleName::parse("data_owner").expect("role")];
        let steward_roles = [RoleName::parse("data_steward").expect("role")];
        let sme_roles = [RoleName::parse("data_sme").expect("role")];

        assert_eq!(
            reg.scope_for_principal("alice", &owner_roles),
            Some(DomainScope::Domain {
                domain: "Investment Group (IG)".to_owned(),
            })
        );
        assert_eq!(
            reg.scope_for_principal("elena", &steward_roles),
            Some(DomainScope::SubDomain {
                domain: "Investment Group (IG)".to_owned(),
                sub_domain: "Market Execution & Analytics".to_owned(),
            })
        );
        assert_eq!(
            reg.scope_for_principal("marcus", &sme_roles),
            Some(DomainScope::SubDomain {
                domain: "Investment Group (IG)".to_owned(),
                sub_domain: "Equity Analytics".to_owned(),
            })
        );

        let wire = reg.to_json_string();
        let mut round_tripped = DomainTaxonomyRegistry::new();
        round_tripped
            .load_json_str(&wire)
            .expect("round-tripped JSON parses");
        assert_eq!(reg, round_tripped);
    }

    #[test]
    fn enforces_data_owner_at_domain_and_steward_sme_at_sub_domain() {
        let bad_owner = r#"{
          "domains": [{ "id": "ig", "code": "IG", "name": "Investment Group (IG)", "sub_domains": [{ "id": "ig_eq", "name": "Equity Analytics" }] }],
          "role_assignments": [{ "principal_slug": "alice", "role": "data_owner", "domain_id": "ig", "sub_domain_id": "ig_eq" }]
        }"#;
        let mut reg = DomainTaxonomyRegistry::new();
        assert!(matches!(
            reg.load_json_str(bad_owner),
            Err(TaxonomyError::InvalidRoleLevel { ref role, .. }) if role == "data_owner"
        ));

        let bad_steward = r#"{
          "domains": [{ "id": "ig", "code": "IG", "name": "Investment Group (IG)", "sub_domains": [{ "id": "ig_eq", "name": "Equity Analytics" }] }],
          "role_assignments": [{ "principal_slug": "elena", "role": "data_steward", "domain_id": "ig", "sub_domain_id": null }]
        }"#;
        assert!(matches!(
            reg.load_json_str(bad_steward),
            Err(TaxonomyError::InvalidRoleLevel { ref role, .. }) if role == "data_steward"
        ));

        let bad_sme = r#"{
          "domains": [{ "id": "ig", "code": "IG", "name": "Investment Group (IG)", "sub_domains": [{ "id": "ig_eq", "name": "Equity Analytics" }] }],
          "role_assignments": [{ "principal_slug": "marcus", "role": "data_sme", "domain_id": "ig" }]
        }"#;
        assert!(matches!(
            reg.load_json_str(bad_sme),
            Err(TaxonomyError::InvalidRoleLevel { ref role, .. }) if role == "data_sme"
        ));
    }
}
