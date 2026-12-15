//! Zero-dependency Cedar policy parser and evaluator with strict Subject ∩ Agent
//! On-Behalf-Of (OBO) least-privilege intersection, Row-Level Security (RLS) predicate
//! extraction, Column-Level Security (CLS) projection, and Qdrant ACL pre-filters.

use std::collections::BTreeSet;
use std::fmt;

use crate::json::write_escaped_str;
use crate::security::{Principal, RoleRegistry};
use crate::types::{ActionName, ColumnName, DatasetId, RoleName, SliceId};

/// Errors produced when parsing or validating Cedar policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CedarError {
    /// Syntax error encountered by the recursive-descent Cedar parser.
    Parse {
        /// Byte offset in the policy source where parsing failed.
        offset: usize,
        /// Human-readable syntax diagnostic.
        message: String,
    },
    /// A `permit` policy targeted a slice namespace other than its owning slice.
    NamespaceViolation {
        /// Identifier of the offending Cedar policy.
        policy_id: String,
        /// Owning slice namespace expected.
        expected_namespace: String,
        /// Conflicting namespace referenced in the `permit` rule.
        found_namespace: String,
    },
}

impl fmt::Display for CedarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { offset, message } => {
                write!(f, "Cedar parse error at byte {offset}: {message}")
            }
            Self::NamespaceViolation {
                policy_id,
                expected_namespace,
                found_namespace,
            } => write!(
                f,
                "Cedar policy '{policy_id}' violates slice namespace isolation: expected '{expected_namespace}', found '{found_namespace}'"
            ),
        }
    }
}

impl std::error::Error for CedarError {}

/// Cedar policy effect (`permit` or `forbid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Grants access when all clauses match and no `forbid` matches.
    Permit,
    /// Unconditionally denies access when all clauses match (always overrides `permit`).
    Forbid,
}

/// Principal scope clause inside a Cedar policy header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalMatcher {
    /// Matches any principal (`principal`).
    Any,
    /// Matches principals holding at least one of the listed Cedar roles (`principal in Role::"..."`).
    InRoles(Vec<RoleName>),
    /// Matches any AI/service agent (`principal is Agent`).
    IsAgent,
    /// Matches any human user (`principal is Human` or `principal is User`).
    IsHuman,
    /// Matches a specific entity (`principal == User::"alice"` or `Agent::"bot"`).
    Specific {
        /// Cedar entity type (`User`, `Agent`, `Role`).
        entity_type: String,
        /// Entity identifier.
        id: String,
    },
}

/// Action scope clause inside a Cedar policy header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionMatcher {
    /// Matches any action (`action`).
    Any,
    /// Matches a single Cedar action (`action == Action::"QueryPaged"`).
    Exact(ActionName),
    /// Matches any action in the list (`action in [Action::"...", ...]`).
    InList(Vec<ActionName>),
}

/// Target resource entity kind in `resource is <Kind>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceKind {
    /// Row-level dataset access (`resource is Row`).
    Row,
    /// Column-level CLS access (`resource is Column`).
    Column,
    /// Dataset-level resource (`resource is Dataset`).
    Dataset,
    /// Any custom entity type.
    Custom(String),
}

/// Resource scope clause inside a Cedar policy header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceMatcher {
    /// Matches any resource (`resource`).
    Any,
    /// Matches a specific resource entity type (`resource is Row`).
    IsType(ResourceKind),
    /// Matches a specific resource entity id (`resource == Dataset::"caspian.trades"`).
    Specific {
        /// Resource entity type.
        entity_type: String,
        /// Resource entity identifier.
        id: String,
    },
}

/// Individual atomic condition inside a `when { ... }` or `unless { ... }` clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// `resource.dataset == "<dataset>"`
    ResourceDatasetEq(String),
    /// `["a", "b"].contains(resource.dataset)`
    ResourceDatasetIn(Vec<String>),
    /// `resource.namespace == "<ns>"`
    ResourceNamespaceEq(String),
    /// `resource.column == "<col>"`
    ResourceColumnEq(String),
    /// `["col_a", "col_b"].contains(resource.column)`
    ResourceColumnIn(Vec<String>),
    /// Row-level equality predicate `resource.<field> == "<value>"`.
    ResourceFieldEq {
        /// Row column/attribute name.
        field: String,
        /// Required equality value.
        value: String,
    },
    /// Row-level membership predicate `["A", "B"].contains(resource.<field>)`.
    ResourceFieldIn {
        /// Row column/attribute name.
        field: String,
        /// Allowed values.
        values: Vec<String>,
    },
    /// `context.is_agent == <bool>`
    ContextIsAgent(bool),
    /// `context.has_human_approval == <bool>`
    ContextHasHumanApproval(bool),
}

/// Single parsed Cedar policy statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Explicit `@id("...")` annotation or generated `policy_<index>`.
    pub id: String,
    /// `permit` or `forbid`.
    pub effect: Effect,
    /// Principal scope constraint.
    pub principal: PrincipalMatcher,
    /// Action scope constraint.
    pub action: ActionMatcher,
    /// Resource scope constraint.
    pub resource: ResourceMatcher,
    /// Conjunction of `when { ... }` conditions.
    pub when: Vec<Condition>,
    /// Conjunction of `unless { ... }` conditions (policy applies when NOT all hold).
    pub unless: Vec<Condition>,
}

/// Parsed collection of Cedar policies.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicySet {
    policies: Vec<Policy>,
}

impl PolicySet {
    /// Parses a Cedar policy document into a `PolicySet`.
    pub fn parse(source: &str) -> Result<Self, CedarError> {
        let mut parser = CedarParser::new(source);
        let policies = parser.parse_all()?;
        Ok(Self { policies })
    }

    /// Returns all parsed policies in declaration order.
    pub fn policies(&self) -> &[Policy] {
        &self.policies
    }

    /// Combines two policy sets into a new `PolicySet` without mutating either input.
    #[must_use]
    pub fn merge(&self, other: &Self) -> Self {
        let policies = self
            .policies
            .iter()
            .chain(other.policies.iter())
            .cloned()
            .collect();
        Self { policies }
    }

    /// Enforces vertical-slice namespace isolation: rejects any `permit` rule that
    /// targets another slice's namespace via `resource.namespace == "..."` or a
    /// namespaced action prefix `<other_slice>::...`.
    pub fn validate_slice_namespace(&self, slice: &SliceId) -> Result<(), CedarError> {
        let expected = slice.as_str();
        for policy in self.policies.iter().filter(|p| p.effect == Effect::Permit) {
            for cond in &policy.when {
                if let Condition::ResourceNamespaceEq(ns) = cond
                    && ns != expected
                {
                    return Err(CedarError::NamespaceViolation {
                        policy_id: policy.id.clone(),
                        expected_namespace: expected.to_owned(),
                        found_namespace: ns.clone(),
                    });
                }
            }
            match &policy.action {
                ActionMatcher::Any => {}
                ActionMatcher::Exact(act) => {
                    if let Some(ns) = act.slice_namespace()
                        && ns != expected
                    {
                        return Err(CedarError::NamespaceViolation {
                            policy_id: policy.id.clone(),
                            expected_namespace: expected.to_owned(),
                            found_namespace: ns.to_owned(),
                        });
                    }
                }
                ActionMatcher::InList(actions) => {
                    for act in actions {
                        if let Some(ns) = act.slice_namespace()
                            && ns != expected
                        {
                            return Err(CedarError::NamespaceViolation {
                                policy_id: policy.id.clone(),
                                expected_namespace: expected.to_owned(),
                                found_namespace: ns.to_owned(),
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Row-Level Security (RLS) predicate pushed down to SQL/DataFusion/Qdrant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RlsPredicate {
    /// Equality filter (`field = value`).
    Eq {
        /// Row field name.
        field: String,
        /// Required value.
        value: String,
    },
    /// Membership filter (`field IN (values...)`).
    InList {
        /// Row field name.
        field: String,
        /// Allowed values.
        values: Vec<String>,
    },
}

/// Column-Level Security (CLS) projection computed via `Action::"ViewColumn"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClsProjection {
    /// Columns permitted to cross the wire.
    pub allowed_columns: Vec<ColumnName>,
    /// Columns stripped server-side before serialization.
    pub dropped_columns: Vec<ColumnName>,
}

impl ClsProjection {
    /// Returns true if the specified column is permitted by this projection.
    pub fn is_column_allowed(&self, column: &ColumnName) -> bool {
        self.allowed_columns.contains(column)
    }
}

/// Zero-leak Qdrant search pre-filter derived directly from verified Cedar entitlements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QdrantAclFilter {
    /// Cedar action required on matched search documents.
    pub required_action: ActionName,
    /// Principal / role tokens allowed to match the `allowed_principals` payload index.
    pub allowed_principals: Vec<String>,
    /// Mandatory RLS payload `must` predicates.
    pub rls_must: Vec<RlsPredicate>,
}

impl QdrantAclFilter {
    /// Serializes this pre-filter into Qdrant's JSON filter payload format.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"must\":[{\"key\":\"acl_action\",\"match\":{\"value\":");
        write_escaped_str(&mut out, self.required_action.short_name());
        out.push_str("}},{\"key\":\"allowed_principals\",\"match\":{\"any\":[");
        for (idx, p) in self.allowed_principals.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_escaped_str(&mut out, p);
        }
        out.push_str("]}}");
        for pred in &self.rls_must {
            out.push(',');
            match pred {
                RlsPredicate::Eq { field, value } => {
                    out.push_str("{\"key\":");
                    write_escaped_str(&mut out, field);
                    out.push_str(",\"match\":{\"value\":");
                    write_escaped_str(&mut out, value);
                    out.push_str("}}");
                }
                RlsPredicate::InList { field, values } => {
                    out.push_str("{\"key\":");
                    write_escaped_str(&mut out, field);
                    out.push_str(",\"match\":{\"any\":[");
                    for (idx, v) in values.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        write_escaped_str(&mut out, v);
                    }
                    out.push_str("]}}");
                }
            }
        }
        out.push_str("]}");
        out
    }
}

/// Effective authorization decision, RLS pushdown predicates, and CLS projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveAuthz {
    /// Final authorization decision (`true` = allowed, `false` = denied).
    pub allowed: bool,
    /// Human-readable explanation of the authorization outcome.
    pub reason: String,
    /// Policy IDs that matched and contributed to this decision.
    pub matched_policy_ids: Vec<String>,
    /// Row-Level Security predicates to enforce as a conjunction (`AND`).
    pub rls_predicates: Vec<RlsPredicate>,
    /// Column-Level Security projection.
    pub cls: ClsProjection,
    /// Evaluated action.
    pub action: ActionName,
    /// Evaluated dataset.
    pub dataset: DatasetId,
    /// Effective principal and role tokens for downstream search ACL pre-filtering.
    pub principal_tokens: Vec<String>,
}

impl EffectiveAuthz {
    /// Builds a mandatory zero-leak Qdrant ACL pre-filter from this effective authorization.
    pub fn to_qdrant_acl_filter(&self) -> QdrantAclFilter {
        let allowed_principals = if self.allowed {
            self.principal_tokens.clone()
        } else {
            Vec::new()
        };
        QdrantAclFilter {
            required_action: self.action.clone(),
            allowed_principals,
            rls_must: self.rls_predicates.clone(),
        }
    }
}

/// Cedar policy evaluator binding a `PolicySet` to an extensible `RoleRegistry`.
#[derive(Debug, Clone)]
pub struct CedarEvaluator {
    policies: PolicySet,
    roles: RoleRegistry,
}

#[derive(Debug, Clone)]
struct SingleEval {
    allowed: bool,
    reason: String,
    matched_policy_ids: Vec<String>,
    rls_predicates: Vec<RlsPredicate>,
    cls: ClsProjection,
    principal_tokens: Vec<String>,
}

impl CedarEvaluator {
    /// Constructs a new `CedarEvaluator` from a parsed `PolicySet` and `RoleRegistry`.
    pub fn new(policies: PolicySet, roles: RoleRegistry) -> Self {
        Self { policies, roles }
    }

    /// Returns a reference to the underlying `PolicySet`.
    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }

    /// Returns a reference to the underlying `RoleRegistry`.
    pub fn roles(&self) -> &RoleRegistry {
        &self.roles
    }

    /// Evaluates Cedar authorization, RLS predicates, and CLS column projection for a principal.
    ///
    /// For `Principal::AgentOnBehalfOf`, enforces strict **Subject ∩ Agent** least-privilege
    /// intersection:
    /// - Decision = `subject.allowed && agent.allowed && scope_ok`
    /// - RLS = conjunction (`AND`) of Subject RLS and Agent RLS
    /// - CLS = intersection of Subject allowed columns and Agent allowed columns
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        principal: &Principal,
        subject_roles: &[RoleName],
        agent_roles: &[RoleName],
        action: &ActionName,
        dataset: &DatasetId,
        all_columns: &[ColumnName],
        has_human_approval: bool,
    ) -> EffectiveAuthz {
        match principal {
            Principal::Human(user_id) => {
                let eff_roles = self.roles.effective_roles(subject_roles);
                let single = self.evaluate_single(
                    false,
                    "User",
                    user_id.as_str(),
                    &eff_roles,
                    action,
                    dataset,
                    all_columns,
                    has_human_approval,
                );
                EffectiveAuthz {
                    allowed: single.allowed,
                    reason: single.reason,
                    matched_policy_ids: single.matched_policy_ids,
                    rls_predicates: single.rls_predicates,
                    cls: single.cls,
                    action: action.clone(),
                    dataset: dataset.clone(),
                    principal_tokens: single.principal_tokens,
                }
            }
            Principal::AgentAutonomous { agent_id, .. } => {
                let eff_roles = self.roles.effective_roles(agent_roles);
                let single = self.evaluate_single(
                    true,
                    "Agent",
                    agent_id.as_str(),
                    &eff_roles,
                    action,
                    dataset,
                    all_columns,
                    has_human_approval,
                );
                EffectiveAuthz {
                    allowed: single.allowed,
                    reason: single.reason,
                    matched_policy_ids: single.matched_policy_ids,
                    rls_predicates: single.rls_predicates,
                    cls: single.cls,
                    action: action.clone(),
                    dataset: dataset.clone(),
                    principal_tokens: single.principal_tokens,
                }
            }
            Principal::AgentOnBehalfOf {
                agent_id,
                subject,
                scopes,
                ..
            } => {
                let eff_subject_roles = self.roles.effective_roles(subject_roles);
                let eff_agent_roles = self.roles.effective_roles(agent_roles);

                let subj = self.evaluate_single(
                    false,
                    "User",
                    subject.as_str(),
                    &eff_subject_roles,
                    action,
                    dataset,
                    all_columns,
                    has_human_approval,
                );
                let agent = self.evaluate_single(
                    true,
                    "Agent",
                    agent_id.as_str(),
                    &eff_agent_roles,
                    action,
                    dataset,
                    all_columns,
                    has_human_approval,
                );
                let scope_ok = scopes.iter().any(|s| s.matches_action(action));

                let allowed = subj.allowed && agent.allowed && scope_ok;
                let reason = if allowed {
                    format!(
                        "allowed by OBO Subject({}) ∩ Agent({}) intersection",
                        subject.as_str(),
                        agent_id.as_str()
                    )
                } else if !scope_ok {
                    format!(
                        "denied: action '{}' is outside OBO delegation scopes for agent '{}'",
                        action.as_str(),
                        agent_id.as_str()
                    )
                } else if !subj.allowed {
                    format!("denied by subject '{}': {}", subject.as_str(), subj.reason)
                } else {
                    format!("denied by agent '{}': {}", agent_id.as_str(), agent.reason)
                };

                // Conjunction of RLS predicates (both Subject AND Agent filters must hold).
                let rls_set: BTreeSet<RlsPredicate> = subj
                    .rls_predicates
                    .into_iter()
                    .chain(agent.rls_predicates)
                    .collect();
                let rls_predicates: Vec<RlsPredicate> = rls_set.into_iter().collect();

                // Intersection of CLS allowed columns preserving original schema order.
                let agent_allowed: BTreeSet<&ColumnName> =
                    agent.cls.allowed_columns.iter().collect();
                let allowed_columns: Vec<ColumnName> = subj
                    .cls
                    .allowed_columns
                    .into_iter()
                    .filter(|col| agent_allowed.contains(col))
                    .collect();
                let allowed_set: BTreeSet<&ColumnName> = allowed_columns.iter().collect();
                let dropped_columns: Vec<ColumnName> = all_columns
                    .iter()
                    .filter(|col| !allowed_set.contains(col))
                    .cloned()
                    .collect();

                let policy_set: BTreeSet<String> = subj
                    .matched_policy_ids
                    .into_iter()
                    .chain(agent.matched_policy_ids)
                    .collect();

                // Intersection of principal tokens for zero-leak search pre-filtering.
                let agent_tokens: BTreeSet<&str> =
                    agent.principal_tokens.iter().map(String::as_str).collect();
                let intersected_tokens: Vec<String> = subj
                    .principal_tokens
                    .iter()
                    .filter(|tok| agent_tokens.contains(tok.as_str()))
                    .cloned()
                    .collect();
                let principal_tokens = if intersected_tokens.is_empty() {
                    vec![format!("obo:{}:{}", subject.as_str(), agent_id.as_str())]
                } else {
                    intersected_tokens
                };

                EffectiveAuthz {
                    allowed,
                    reason,
                    matched_policy_ids: policy_set.into_iter().collect(),
                    rls_predicates,
                    cls: ClsProjection {
                        allowed_columns,
                        dropped_columns,
                    },
                    action: action.clone(),
                    dataset: dataset.clone(),
                    principal_tokens,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_single(
        &self,
        is_agent: bool,
        entity_type: &str,
        entity_id: &str,
        effective_roles: &BTreeSet<RoleName>,
        action: &ActionName,
        dataset: &DatasetId,
        all_columns: &[ColumnName],
        has_human_approval: bool,
    ) -> SingleEval {
        let mut permit_ids = Vec::new();
        let mut forbid_ids = Vec::new();
        let mut rls_set = BTreeSet::new();

        for policy in &self.policies.policies {
            if !matches_principal(&policy.principal, is_agent, entity_type, entity_id, effective_roles)
            {
                continue;
            }
            if !matches_action(&policy.action, action) {
                continue;
            }
            if !matches_non_column_resource(&policy.resource, dataset) {
                continue;
            }
            if !conditions_match(
                &policy.when,
                &policy.unless,
                dataset,
                None,
                is_agent,
                has_human_approval,
            ) {
                continue;
            }

            match policy.effect {
                Effect::Permit => {
                    permit_ids.push(policy.id.clone());
                    for pred in extract_rls_predicates(&policy.when) {
                        rls_set.insert(pred);
                    }
                }
                Effect::Forbid => {
                    forbid_ids.push(policy.id.clone());
                }
            }
        }

        let allowed = !permit_ids.is_empty() && forbid_ids.is_empty();
        let (reason, matched_policy_ids) = if !forbid_ids.is_empty() {
            (
                format!(
                    "explicitly forbidden by Cedar policy [{}]",
                    forbid_ids.join(", ")
                ),
                forbid_ids,
            )
        } else if permit_ids.is_empty() {
            (
                format!(
                    "default deny: no Cedar permit matched action '{}' on dataset '{}'",
                    action.as_str(),
                    dataset.as_str()
                ),
                Vec::new(),
            )
        } else {
            (
                format!("permitted by Cedar policy [{}]", permit_ids.join(", ")),
                permit_ids,
            )
        };

        let cls = self.evaluate_cls(
            is_agent,
            entity_type,
            entity_id,
            effective_roles,
            dataset,
            all_columns,
            has_human_approval,
            allowed,
        );

        let principal_tokens = effective_roles
            .iter()
            .map(|r| format!("Role::{}", r.as_str()))
            .chain(std::iter::once(format!("{entity_type}::{entity_id}")))
            .collect();

        SingleEval {
            allowed,
            reason,
            matched_policy_ids,
            rls_predicates: rls_set.into_iter().collect(),
            cls,
            principal_tokens,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_cls(
        &self,
        is_agent: bool,
        entity_type: &str,
        entity_id: &str,
        effective_roles: &BTreeSet<RoleName>,
        dataset: &DatasetId,
        all_columns: &[ColumnName],
        has_human_approval: bool,
        main_action_allowed: bool,
    ) -> ClsProjection {
        let view_col_action = ActionName::parse("Action::ViewColumn").expect("valid constant");
        let has_any_view_column_permit = self.policies.policies.iter().any(|p| {
            p.effect == Effect::Permit
                && matches_action(&p.action, &view_col_action)
                && matches!(
                    p.resource,
                    ResourceMatcher::Any | ResourceMatcher::IsType(ResourceKind::Column)
                )
        });

        let mut allowed_columns = Vec::new();
        let mut dropped_columns = Vec::new();

        for col in all_columns {
            let mut permitted = false;
            let mut forbidden = false;

            for policy in &self.policies.policies {
                if !matches_principal(
                    &policy.principal,
                    is_agent,
                    entity_type,
                    entity_id,
                    effective_roles,
                ) {
                    continue;
                }
                if !matches_action(&policy.action, &view_col_action) {
                    continue;
                }
                if !matches!(
                    policy.resource,
                    ResourceMatcher::Any | ResourceMatcher::IsType(ResourceKind::Column)
                ) {
                    continue;
                }
                if !conditions_match(
                    &policy.when,
                    &policy.unless,
                    dataset,
                    Some(col.as_str()),
                    is_agent,
                    has_human_approval,
                ) {
                    continue;
                }

                match policy.effect {
                    Effect::Permit => permitted = true,
                    Effect::Forbid => forbidden = true,
                }
            }

            let col_allowed = if has_any_view_column_permit {
                permitted && !forbidden
            } else {
                main_action_allowed && !forbidden
            };

            if col_allowed {
                allowed_columns.push(col.clone());
            } else {
                dropped_columns.push(col.clone());
            }
        }

        ClsProjection {
            allowed_columns,
            dropped_columns,
        }
    }
}

fn matches_principal(
    matcher: &PrincipalMatcher,
    is_agent: bool,
    entity_type: &str,
    entity_id: &str,
    effective_roles: &BTreeSet<RoleName>,
) -> bool {
    match matcher {
        PrincipalMatcher::Any => true,
        PrincipalMatcher::InRoles(roles) => roles.iter().any(|r| effective_roles.contains(r)),
        PrincipalMatcher::IsAgent => is_agent,
        PrincipalMatcher::IsHuman => !is_agent,
        PrincipalMatcher::Specific {
            entity_type: expected_ty,
            id,
        } => {
            if expected_ty == "Role" {
                effective_roles.iter().any(|r| r.as_str() == id)
            } else {
                expected_ty == entity_type && id == entity_id
            }
        }
    }
}

fn matches_action(matcher: &ActionMatcher, action: &ActionName) -> bool {
    match matcher {
        ActionMatcher::Any => true,
        ActionMatcher::Exact(target) => target.matches_action(action),
        ActionMatcher::InList(list) => list.iter().any(|target| target.matches_action(action)),
    }
}

fn matches_non_column_resource(matcher: &ResourceMatcher, dataset: &DatasetId) -> bool {
    match matcher {
        ResourceMatcher::Any
        | ResourceMatcher::IsType(
            ResourceKind::Row | ResourceKind::Dataset | ResourceKind::Custom(_),
        ) => true,
        ResourceMatcher::IsType(ResourceKind::Column) => false,
        ResourceMatcher::Specific { id, .. } => id == dataset.as_str(),
    }
}

fn conditions_match(
    when: &[Condition],
    unless: &[Condition],
    dataset: &DatasetId,
    column: Option<&str>,
    is_agent: bool,
    has_human_approval: bool,
) -> bool {
    let when_ok = when
        .iter()
        .all(|c| eval_condition(c, dataset, column, is_agent, has_human_approval));
    if !when_ok {
        return false;
    }
    if unless.is_empty() {
        return true;
    }
    let unless_holds = unless
        .iter()
        .all(|c| eval_condition(c, dataset, column, is_agent, has_human_approval));
    !unless_holds
}

fn eval_condition(
    cond: &Condition,
    dataset: &DatasetId,
    column: Option<&str>,
    is_agent: bool,
    has_human_approval: bool,
) -> bool {
    match cond {
        Condition::ResourceDatasetEq(ds) => dataset.as_str() == ds,
        Condition::ResourceDatasetIn(list) => list.iter().any(|ds| ds == dataset.as_str()),
        Condition::ResourceNamespaceEq(ns) => {
            dataset.as_str() == ns
                || dataset.namespace() == ns
                || dataset.as_str().starts_with(&format!("{ns}."))
                || dataset.as_str().starts_with(&format!("{ns}::"))
        }
        Condition::ResourceColumnEq(col) => column == Some(col.as_str()),
        Condition::ResourceColumnIn(cols) => {
            column.is_some_and(|c| cols.iter().any(|allowed| allowed == c))
        }
        // Row-level predicates do not disqualify a policy at request-evaluation time;
        // they are pushed down as RLS predicates to the data engine.
        Condition::ResourceFieldEq { .. } | Condition::ResourceFieldIn { .. } => true,
        Condition::ContextIsAgent(expected) => is_agent == *expected,
        Condition::ContextHasHumanApproval(expected) => has_human_approval == *expected,
    }
}

fn extract_rls_predicates(when: &[Condition]) -> impl Iterator<Item = RlsPredicate> + '_ {
    when.iter().filter_map(|cond| match cond {
        Condition::ResourceFieldEq { field, value } => Some(RlsPredicate::Eq {
            field: field.clone(),
            value: value.clone(),
        }),
        Condition::ResourceFieldIn { field, values } => Some(RlsPredicate::InList {
            field: field.clone(),
            values: values.clone(),
        }),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Recursive-descent Cedar parser (zero external dependencies)
// ---------------------------------------------------------------------------

struct CedarParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CedarParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> CedarError {
        CedarError::Parse {
            offset: self.pos,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.src[self.pos..].starts_with(s)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), CedarError> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.starts_with("//") {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else if self.starts_with("/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if self.starts_with("*/") {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(self.err("unterminated block comment"));
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn expect_char(&mut self, expected: char) -> Result<(), CedarError> {
        self.skip_ws_and_comments()?;
        if self.src[self.pos..].starts_with(expected) {
            self.pos += expected.len_utf8();
            Ok(())
        } else {
            Err(self.err(format!("expected '{expected}'")))
        }
    }

    fn expect_str(&mut self, expected: &str) -> Result<(), CedarError> {
        self.skip_ws_and_comments()?;
        if self.starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("expected '{expected}'")))
        }
    }

    fn consume_keyword(&mut self, kw: &str) -> Result<bool, CedarError> {
        self.skip_ws_and_comments()?;
        if !self.starts_with(kw) {
            return Ok(false);
        }
        let next = self.bytes.get(self.pos + kw.len()).copied();
        let boundary = next.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
        if boundary {
            self.pos += kw.len();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_ident(&mut self) -> Result<String, CedarError> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        let Some(first) = self.peek() else {
            return Err(self.err("expected identifier, found EOF"));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(self.err(format!(
                "expected identifier, found '{}'",
                first as char
            )));
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_string_literal(&mut self) -> Result<String, CedarError> {
        self.skip_ws_and_comments()?;
        if self.peek() != Some(b'"') {
            return Err(self.err("expected string literal"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        other => out.push(other as char),
                    }
                }
                _ => {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("invalid UTF-8"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated string literal"))
    }

    /// Parses a Cedar entity reference such as `Role::"data_owner"`, `Action::"QueryPaged"`,
    /// or `access_requests::Action::"ApproveAccess"`.
    fn parse_entity_ref(&mut self) -> Result<(String, String), CedarError> {
        let mut entity_type = self.parse_ident()?;
        self.expect_str("::")?;
        while self.peek() != Some(b'"') {
            let next_seg = self.parse_ident()?;
            entity_type.push_str("::");
            entity_type.push_str(&next_seg);
            self.expect_str("::")?;
        }
        let id = self.parse_string_literal()?;
        Ok((entity_type, id))
    }

    fn parse_all(&mut self) -> Result<Vec<Policy>, CedarError> {
        let mut policies = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() {
                break;
            }
            let policy = self.parse_policy(policies.len())?;
            policies.push(policy);
        }
        Ok(policies)
    }

    fn parse_policy(&mut self, index: usize) -> Result<Policy, CedarError> {
        let mut explicit_id = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'@') {
                self.pos += 1;
                let ann_name = self.parse_ident()?;
                self.expect_char('(')?;
                let ann_val = self.parse_string_literal()?;
                self.expect_char(')')?;
                if ann_name == "id" {
                    explicit_id = Some(ann_val);
                }
            } else {
                break;
            }
        }

        let effect = if self.consume_keyword("permit")? {
            Effect::Permit
        } else if self.consume_keyword("forbid")? {
            Effect::Forbid
        } else {
            return Err(self.err("expected 'permit' or 'forbid'"));
        };

        self.expect_char('(')?;
        let principal = self.parse_principal_clause()?;
        self.expect_char(',')?;
        let action = self.parse_action_clause()?;
        self.expect_char(',')?;
        let resource = self.parse_resource_clause()?;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b',') {
            self.pos += 1;
        }
        self.expect_char(')')?;

        let mut when = Vec::new();
        let mut unless = Vec::new();
        loop {
            if self.consume_keyword("when")? {
                self.expect_char('{')?;
                let mut conds = self.parse_conditions()?;
                self.expect_char('}')?;
                when.append(&mut conds);
            } else if self.consume_keyword("unless")? {
                self.expect_char('{')?;
                let mut conds = self.parse_conditions()?;
                self.expect_char('}')?;
                unless.append(&mut conds);
            } else {
                break;
            }
        }

        self.expect_char(';')?;

        Ok(Policy {
            id: explicit_id.unwrap_or_else(|| format!("policy_{index}")),
            effect,
            principal,
            action,
            resource,
            when,
            unless,
        })
    }

    fn parse_principal_clause(&mut self) -> Result<PrincipalMatcher, CedarError> {
        if !self.consume_keyword("principal")? {
            return Err(self.err("expected 'principal' clause"));
        }
        self.skip_ws_and_comments()?;
        if self.consume_keyword("in")? {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'[') {
                let roles = self.parse_role_list()?;
                Ok(PrincipalMatcher::InRoles(roles))
            } else {
                let (ty, id) = self.parse_entity_ref()?;
                if ty != "Role" {
                    return Ok(PrincipalMatcher::Specific {
                        entity_type: ty,
                        id,
                    });
                }
                let role = RoleName::parse(&id)
                    .map_err(|e| self.err(format!("invalid Role in Cedar policy: {e}")))?;
                Ok(PrincipalMatcher::InRoles(vec![role]))
            }
        } else if self.consume_keyword("is")? {
            let kind = self.parse_ident()?;
            match kind.as_str() {
                "Agent" => Ok(PrincipalMatcher::IsAgent),
                "Human" | "User" => Ok(PrincipalMatcher::IsHuman),
                other => Err(self.err(format!("unsupported principal type '{other}'"))),
            }
        } else if self.starts_with("==") {
            self.pos += 2;
            let (ty, id) = self.parse_entity_ref()?;
            Ok(PrincipalMatcher::Specific {
                entity_type: ty,
                id,
            })
        } else {
            Ok(PrincipalMatcher::Any)
        }
    }

    fn parse_role_list(&mut self) -> Result<Vec<RoleName>, CedarError> {
        self.expect_char('[')?;
        let mut roles = Vec::new();
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(roles);
        }
        loop {
            let (ty, id) = self.parse_entity_ref()?;
            if ty != "Role" {
                return Err(self.err(format!("expected Role entity in role list, found '{ty}'")));
            }
            let role = RoleName::parse(&id)
                .map_err(|e| self.err(format!("invalid Role in Cedar policy: {e}")))?;
            roles.push(role);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    break;
                }
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            } else {
                return Err(self.err("expected ',' or ']' in role list"));
            }
        }
        Ok(roles)
    }

    fn parse_action_clause(&mut self) -> Result<ActionMatcher, CedarError> {
        if !self.consume_keyword("action")? {
            return Err(self.err("expected 'action' clause"));
        }
        self.skip_ws_and_comments()?;
        if self.starts_with("==") {
            self.pos += 2;
            let action = self.parse_action_ref()?;
            Ok(ActionMatcher::Exact(action))
        } else if self.consume_keyword("in")? {
            self.expect_char('[')?;
            let mut actions = Vec::new();
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ActionMatcher::InList(actions));
            }
            loop {
                actions.push(self.parse_action_ref()?);
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                } else if self.peek() == Some(b']') {
                    self.pos += 1;
                    break;
                } else {
                    return Err(self.err("expected ',' or ']' in action list"));
                }
            }
            Ok(ActionMatcher::InList(actions))
        } else {
            Ok(ActionMatcher::Any)
        }
    }

    fn parse_action_ref(&mut self) -> Result<ActionName, CedarError> {
        let (ty, id) = self.parse_entity_ref()?;
        let canonical = if ty == "Action" {
            format!("Action::{id}")
        } else if let Some(prefix) = ty.strip_suffix("::Action") {
            format!("{prefix}::{id}")
        } else {
            format!("{ty}::{id}")
        };
        ActionName::parse(&canonical)
            .map_err(|e| self.err(format!("invalid Action in Cedar policy: {e}")))
    }

    fn parse_resource_clause(&mut self) -> Result<ResourceMatcher, CedarError> {
        if !self.consume_keyword("resource")? {
            return Err(self.err("expected 'resource' clause"));
        }
        self.skip_ws_and_comments()?;
        if self.consume_keyword("is")? {
            let kind = self.parse_ident()?;
            let parsed = match kind.as_str() {
                "Row" => ResourceKind::Row,
                "Column" => ResourceKind::Column,
                "Dataset" => ResourceKind::Dataset,
                other => ResourceKind::Custom(other.to_owned()),
            };
            Ok(ResourceMatcher::IsType(parsed))
        } else if self.starts_with("==") {
            self.pos += 2;
            let (ty, id) = self.parse_entity_ref()?;
            Ok(ResourceMatcher::Specific {
                entity_type: ty,
                id,
            })
        } else {
            Ok(ResourceMatcher::Any)
        }
    }

    fn parse_conditions(&mut self) -> Result<Vec<Condition>, CedarError> {
        let mut conditions = Vec::new();
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'}') {
            return Ok(conditions);
        }
        loop {
            let cond = self.parse_single_condition()?;
            conditions.push(cond);
            self.skip_ws_and_comments()?;
            if self.starts_with("&&") {
                self.pos += 2;
            } else {
                break;
            }
        }
        Ok(conditions)
    }

    fn parse_single_condition(&mut self) -> Result<Condition, CedarError> {
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'(') {
            self.pos += 1;
            let cond = self.parse_single_condition()?;
            self.expect_char(')')?;
            return Ok(cond);
        }
        if self.peek() == Some(b'[') {
            let values = self.parse_string_list()?;
            self.expect_str(".contains")?;
            self.expect_char('(')?;
            let root = self.parse_ident()?;
            if root != "resource" {
                return Err(self.err(format!(
                    "expected 'resource.<field>' inside .contains(...), found '{root}'"
                )));
            }
            self.expect_char('.')?;
            let field = self.parse_ident()?;
            self.expect_char(')')?;
            return Ok(match field.as_str() {
                "column" => Condition::ResourceColumnIn(values),
                "dataset" => Condition::ResourceDatasetIn(values),
                _ => Condition::ResourceFieldIn { field, values },
            });
        }
        if self.peek() == Some(b'!') {
            self.pos += 1;
            let inner = self.parse_single_condition()?;
            return match inner {
                Condition::ContextIsAgent(v) => Ok(Condition::ContextIsAgent(!v)),
                Condition::ContextHasHumanApproval(v) => {
                    Ok(Condition::ContextHasHumanApproval(!v))
                }
                _ => Err(self.err("negation '!' is only supported on boolean context conditions")),
            };
        }

        let root = self.parse_ident()?;
        self.expect_char('.')?;
        let field = self.parse_ident()?;
        self.skip_ws_and_comments()?;

        match root.as_str() {
            "resource" => {
                self.expect_str("==")?;
                let value = self.parse_string_literal()?;
                Ok(match field.as_str() {
                    "dataset" => Condition::ResourceDatasetEq(value),
                    "namespace" => Condition::ResourceNamespaceEq(value),
                    "column" => Condition::ResourceColumnEq(value),
                    _ => Condition::ResourceFieldEq { field, value },
                })
            }
            "context" => {
                let expected = if self.starts_with("==") {
                    self.pos += 2;
                    self.parse_bool_literal()?
                } else {
                    true
                };
                match field.as_str() {
                    "is_agent" => Ok(Condition::ContextIsAgent(expected)),
                    "has_human_approval" => Ok(Condition::ContextHasHumanApproval(expected)),
                    other => Err(self.err(format!("unsupported context attribute '{other}'"))),
                }
            }
            other => Err(self.err(format!(
                "unsupported condition root '{other}'; expected 'resource' or 'context'"
            ))),
        }
    }

    fn parse_string_list(&mut self) -> Result<Vec<String>, CedarError> {
        self.expect_char('[')?;
        let mut values = Vec::new();
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(values);
        }
        loop {
            values.push(self.parse_string_literal()?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    break;
                }
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            } else {
                return Err(self.err("expected ',' or ']' in string list"));
            }
        }
        Ok(values)
    }

    fn parse_bool_literal(&mut self) -> Result<bool, CedarError> {
        if self.consume_keyword("true")? {
            Ok(true)
        } else if self.consume_keyword("false")? {
            Ok(false)
        } else {
            Err(self.err("expected boolean literal 'true' or 'false'"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonValue;
    use crate::types::{AgentId, DelegationId, UserId};

    const SAMPLE_POLICIES: &str = r#"
        // Data owners can query paged, aggregate, detail, and export on caspian.trades
        @id("owner-full-access")
        permit(
            principal in Role::"data_owner",
            action in [Action::"QueryPaged", Action::"QueryAggregate", Action::"ViewDetail", Action::"Export"],
            resource is Row
        ) when {
            resource.dataset == "caspian.trades" &&
            ["NYSE", "NASDAQ", "IEX"].contains(resource.venue)
        };

        @id("owner-view-columns")
        permit(
            principal in Role::"data_owner",
            action == Action::"ViewColumn",
            resource is Column
        ) when {
            resource.dataset == "caspian.trades"
        };

        // Consumers can view paged tables and detail, restricted to IEX venue
        @id("consumer-table-iex")
        permit(
            principal in Role::"data_consumer",
            action in [Action::"QueryPaged", Action::"ViewDetail"],
            resource is Row
        ) when {
            resource.dataset == "caspian.trades" &&
            resource.venue == "IEX"
        };

        @id("consumer-view-columns")
        permit(
            principal in Role::"data_consumer",
            action == Action::"ViewColumn",
            resource is Column
        ) when {
            resource.dataset == "caspian.trades"
        };

        // Forbid AI agents from seeing fee_bps column (CLS)
        @id("forbid-agent-fee-bps")
        forbid(
            principal is Agent,
            action == Action::"ViewColumn",
            resource is Column
        ) when {
            resource.column == "fee_bps"
        };

        // Forbid AI agents from Export unless human approval is present
        @id("forbid-agent-export-without-approval")
        forbid(
            principal is Agent,
            action == Action::"Export",
            resource
        ) when {
            context.is_agent == true &&
            context.has_human_approval == false
        };

        // Forbid AI agents from QueryAggregate (Chart denied while Table allowed)
        @id("forbid-agent-chart-aggregate")
        forbid(
            principal is Agent,
            action == Action::"QueryAggregate",
            resource is Row
        );
    "#;

    fn cols() -> Vec<ColumnName> {
        ["trade_id", "symbol", "venue", "price", "fee_bps"]
            .into_iter()
            .map(|c| ColumnName::parse(c).unwrap())
            .collect()
    }

    #[test]
    fn cedar_obo_strict_subject_intersect_agent_rls_and_cls() {
        let ps = PolicySet::parse(SAMPLE_POLICIES).expect("valid cedar policies");
        let eval = CedarEvaluator::new(ps, RoleRegistry::default_portico());
        let dataset = DatasetId::parse("caspian.trades").unwrap();
        let all_cols = cols();

        let obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-1").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: DelegationId::parse("deleg-1").unwrap(),
            scopes: vec![
                ActionName::parse("QueryPaged").unwrap(),
                ActionName::parse("QueryAggregate").unwrap(),
                ActionName::parse("Export").unwrap(),
            ],
        };

        // Subject is data_owner (venues: NYSE/NASDAQ/IEX, all 5 columns);
        // Agent is data_consumer (venue: IEX, fee_bps forbidden by CLS).
        let res = eval.evaluate(
            &obo,
            &[RoleName::parse("data_owner").unwrap()],
            &[RoleName::parse("data_consumer").unwrap()],
            &ActionName::parse("QueryPaged").unwrap(),
            &dataset,
            &all_cols,
            false,
        );

        assert!(res.allowed, "Table QueryPaged should be allowed for OBO");
        // RLS MUST be conjunction of Subject's InList AND Agent's Eq
        assert_eq!(res.rls_predicates.len(), 2);
        assert!(res.rls_predicates.contains(&RlsPredicate::Eq {
            field: "venue".to_owned(),
            value: "IEX".to_owned(),
        }));
        assert!(res.rls_predicates.contains(&RlsPredicate::InList {
            field: "venue".to_owned(),
            values: vec!["NYSE".to_owned(), "NASDAQ".to_owned(), "IEX".to_owned()],
        }));

        // CLS MUST drop fee_bps because Agent is forbidden from viewing fee_bps
        assert!(
            !res.cls
                .is_column_allowed(&ColumnName::parse("fee_bps").unwrap())
        );
        assert!(
            res.cls
                .is_column_allowed(&ColumnName::parse("symbol").unwrap())
        );
        assert_eq!(res.cls.dropped_columns.len(), 1);
        assert_eq!(res.cls.dropped_columns[0].as_str(), "fee_bps");

        // Export without human approval is forbidden for Agent
        let export_denied = eval.evaluate(
            &obo,
            &[RoleName::parse("data_owner").unwrap()],
            &[RoleName::parse("data_owner").unwrap()],
            &ActionName::parse("Export").unwrap(),
            &dataset,
            &all_cols,
            false,
        );
        assert!(!export_denied.allowed);

        // Export WITH human approval succeeds when both subject & agent are permitted & scoped
        let export_approved = eval.evaluate(
            &obo,
            &[RoleName::parse("data_owner").unwrap()],
            &[RoleName::parse("data_owner").unwrap()],
            &ActionName::parse("Export").unwrap(),
            &dataset,
            &all_cols,
            true,
        );
        assert!(export_approved.allowed);

        // Out-of-scope action is denied even if both subject and agent have Cedar permit
        let detail_out_of_scope = eval.evaluate(
            &obo,
            &[RoleName::parse("data_owner").unwrap()],
            &[RoleName::parse("data_owner").unwrap()],
            &ActionName::parse("ViewDetail").unwrap(),
            &dataset,
            &all_cols,
            false,
        );
        assert!(!detail_out_of_scope.allowed);
        assert!(detail_out_of_scope.reason.contains("outside OBO delegation scopes"));
    }

    #[test]
    fn cedar_namespace_isolation_rejects_cross_slice_permit() {
        let slice = SliceId::parse("access_requests").unwrap();

        let valid = r#"
            @id("own-slice-permit")
            permit(principal in Role::"data_governor", action == Action::"ApproveAccess", resource)
            when { resource.namespace == "access_requests" };

            @id("cross-slice-forbid-is-ok")
            forbid(principal is Agent, action == Action::"Export", resource)
            when { resource.namespace == "trading_desk" };
        "#;
        let ps_ok = PolicySet::parse(valid).unwrap();
        assert!(ps_ok.validate_slice_namespace(&slice).is_ok());

        let cross_slice_permit = r#"
            @id("illegal-cross-slice-permit")
            permit(principal in Role::"data_consumer", action == Action::"QueryPaged", resource)
            when { resource.namespace == "trading_desk" };
        "#;
        let ps_bad = PolicySet::parse(cross_slice_permit).unwrap();
        let err = ps_bad
            .validate_slice_namespace(&slice)
            .expect_err("must reject cross-slice permit");
        assert!(matches!(
            err,
            CedarError::NamespaceViolation {
                ref expected_namespace,
                ref found_namespace,
                ..
            } if expected_namespace == "access_requests" && found_namespace == "trading_desk"
        ));
    }

    #[test]
    fn cedar_role_inheritance_and_qdrant_acl_filter() {
        let policy = r#"
            @id("governor-read")
            permit(principal in Role::"data_governor", action == Action::"ViewAccessQueue", resource)
            when { resource.region == "EMEA" };
        "#;
        let eval = CedarEvaluator::new(
            PolicySet::parse(policy).unwrap(),
            RoleRegistry::default_portico(),
        );
        let human = Principal::Human(UserId::parse("carol").unwrap());
        let authz = eval.evaluate(
            &human,
            &[RoleName::parse("enterprise_data_governor").unwrap()],
            &[],
            &ActionName::parse("ViewAccessQueue").unwrap(),
            &DatasetId::parse("access_requests.queue").unwrap(),
            &[],
            false,
        );
        assert!(authz.allowed);

        let filter = authz.to_qdrant_acl_filter();
        assert!(filter.allowed_principals.contains(&"Role::data_governor".to_owned()));
        assert!(
            filter
                .allowed_principals
                .contains(&"Role::enterprise_data_governor".to_owned())
        );
        assert_eq!(filter.rls_must.len(), 1);
        assert!(JsonValue::parse(&filter.to_json()).is_ok());
    }
}
