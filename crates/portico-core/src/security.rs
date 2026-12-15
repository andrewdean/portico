//! First-order security identity (`Principal`), extensible Cedar role hierarchy
//! (`RoleRegistry`), visual persona accents, and thread-safe `AuditLedger`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::capability::{hex_encode, sha256};
use crate::json::{JsonValue, write_escaped_str};
use crate::types::{ActionName, AgentId, DelegationId, RoleName, TypeError, UserId};

/// Genesis `prev_hash` (64 ASCII zeros) anchoring the first record in an [`AuditLedger`] hash chain.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// First-order actor identity distinguishing humans, autonomous agents, and
/// On-Behalf-Of (OBO) delegated agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// Authenticated human user acting directly.
    Human(UserId),
    /// Autonomous AI/service agent acting under its own identity and owning team.
    AgentAutonomous {
        /// Unique identifier of the autonomous agent.
        agent_id: AgentId,
        /// Owning team accountable for the agent.
        owner_team: String,
    },
    /// AI/service agent acting on behalf of a human subject under a scoped delegation.
    AgentOnBehalfOf {
        /// Acting agent identity.
        agent_id: AgentId,
        /// Delegating human subject identity.
        subject: UserId,
        /// Revocable delegation token identifier.
        delegation_id: DelegationId,
        /// Explicit action scopes granted by the human delegation.
        scopes: Vec<ActionName>,
    },
}

impl Principal {
    /// Returns the immediate actor identifier (the user for humans, or the agent id for agents).
    pub fn actor_id(&self) -> &str {
        match self {
            Self::Human(user) => user.as_str(),
            Self::AgentAutonomous { agent_id, .. } | Self::AgentOnBehalfOf { agent_id, .. } => {
                agent_id.as_str()
            }
        }
    }

    /// Returns the human subject identifier if a human is directly acting or delegating.
    pub fn subject_id(&self) -> Option<&UserId> {
        match self {
            Self::Human(user) | Self::AgentOnBehalfOf { subject: user, .. } => Some(user),
            Self::AgentAutonomous { .. } => None,
        }
    }

    /// Returns the OBO delegation identifier when acting on behalf of a human.
    pub fn delegation_id(&self) -> Option<&DelegationId> {
        match self {
            Self::AgentOnBehalfOf { delegation_id, .. } => Some(delegation_id),
            Self::Human(_) | Self::AgentAutonomous { .. } => None,
        }
    }

    /// Returns true if the immediate actor is an AI/service agent.
    pub fn is_agent(&self) -> bool {
        matches!(
            self,
            Self::AgentAutonomous { .. } | Self::AgentOnBehalfOf { .. }
        )
    }

    /// Returns the delegated action scopes when this principal is `AgentOnBehalfOf`.
    pub fn scopes(&self) -> Option<&[ActionName]> {
        match self {
            Self::AgentOnBehalfOf { scopes, .. } => Some(scopes),
            Self::Human(_) | Self::AgentAutonomous { .. } => None,
        }
    }

    /// Returns a stable machine-readable label for the principal variant.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Human(_) => "human",
            Self::AgentAutonomous { .. } => "agent_autonomous",
            Self::AgentOnBehalfOf { .. } => "agent_obo",
        }
    }
}

/// Visual persona accent decoupled from Cedar authorization roles, mapped to CSS `[data-role]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VisualAccent {
    /// Data owner / steward / governor palette (`data-role="owner"`).
    Owner,
    /// Data consumer palette (`data-role="consumer"`).
    Consumer,
    /// Data product creator palette (`data-role="creator"`).
    Creator,
    /// Platform provider / operations palette (`data-role="provider"`).
    Provider,
}

impl VisualAccent {
    /// Returns the HTML `data-role` attribute value for this visual accent.
    pub fn as_data_role(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Consumer => "consumer",
            Self::Creator => "creator",
            Self::Provider => "provider",
        }
    }
}

impl fmt::Display for VisualAccent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_data_role())
    }
}

impl FromStr for VisualAccent {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "owner" => Ok(Self::Owner),
            "consumer" => Ok(Self::Consumer),
            "creator" => Ok(Self::Creator),
            "provider" => Ok(Self::Provider),
            "" => Err(TypeError::Empty {
                kind: "VisualAccent",
            }),
            other => Err(TypeError::InvalidFormat {
                kind: "VisualAccent",
                value: other.to_owned(),
                reason: "must be one of 'owner', 'consumer', 'creator', or 'provider'",
            }),
        }
    }
}

/// Declarative Cedar role definition with parent inheritance and UI visual accent mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDefinition {
    /// Unique Cedar role name.
    pub name: RoleName,
    /// Parent roles whose permissions this role inherits.
    pub parents: Vec<RoleName>,
    /// Visual accent mapped to `[data-role]` in the Portal Shell.
    pub visual_accent: VisualAccent,
}

/// Runtime-extensible registry of Cedar roles, inheritance edges, and visual accents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRegistry {
    roles: BTreeMap<RoleName, RoleDefinition>,
}

impl Default for RoleRegistry {
    fn default() -> Self {
        Self::default_portico()
    }
}

impl RoleRegistry {
    /// Creates an empty registry with no pre-loaded roles.
    pub fn empty() -> Self {
        Self {
            roles: BTreeMap::new(),
        }
    }

    /// Creates a registry pre-loaded with all 9 canonical `Portico` authorization roles.
    pub fn default_portico() -> Self {
        let mut registry = Self::empty();
        let builtins: [(&str, &[&str], VisualAccent); 9] = [
            ("data_operations", &[], VisualAccent::Provider),
            ("data_sme", &[], VisualAccent::Owner),
            ("data_owner", &[], VisualAccent::Owner),
            ("data_steward", &[], VisualAccent::Owner),
            ("data_governor", &[], VisualAccent::Owner),
            (
                "enterprise_data_governor",
                &["data_governor"],
                VisualAccent::Owner,
            ),
            ("data_consumer", &[], VisualAccent::Consumer),
            ("product_creator", &[], VisualAccent::Creator),
            ("platform_provider", &[], VisualAccent::Provider),
        ];

        for (name, parents, visual_accent) in builtins {
            let role_name = RoleName::parse(name).expect("built-in Portico role name is valid");
            let parent_names = parents
                .iter()
                .map(|p| RoleName::parse(p).expect("built-in parent role name is valid"))
                .collect();
            registry.register_role(RoleDefinition {
                name: role_name,
                parents: parent_names,
                visual_accent,
            });
        }
        registry
    }

    /// Registers or updates a role definition for arbitrary runtime extensibility.
    pub fn register_role(&mut self, definition: RoleDefinition) {
        self.roles.insert(definition.name.clone(), definition);
    }

    /// Looks up a registered role definition by name.
    pub fn get(&self, role: &RoleName) -> Option<&RoleDefinition> {
        self.roles.get(role)
    }

    /// Iterates over all registered role definitions in deterministic key order.
    pub fn all_roles(&self) -> impl Iterator<Item = &RoleDefinition> {
        self.roles.values()
    }

    /// Expands a set of directly assigned roles into the transitive closure of
    /// all effective roles (cycle-safe).
    pub fn effective_roles(&self, assigned: &[RoleName]) -> BTreeSet<RoleName> {
        let mut visited = BTreeSet::new();
        for role in assigned {
            self.collect_ancestors(role, &mut visited);
        }
        visited
    }

    fn collect_ancestors(&self, role: &RoleName, visited: &mut BTreeSet<RoleName>) {
        if !visited.insert(role.clone()) {
            return;
        }
        if let Some(def) = self.roles.get(role) {
            for parent in &def.parents {
                self.collect_ancestors(parent, visited);
            }
        }
    }

    /// Resolves the `VisualAccent` for a single role, defaulting to `VisualAccent::Consumer`
    /// if the role is not registered.
    pub fn visual_accent_for(&self, role: &RoleName) -> VisualAccent {
        self.roles
            .get(role)
            .map_or(VisualAccent::Consumer, |def| def.visual_accent)
    }

    /// Resolves the `VisualAccent` for a slice of roles (first registered role wins,
    /// falling back to `VisualAccent::Consumer`).
    pub fn visual_accent_for_roles(&self, roles: &[RoleName]) -> VisualAccent {
        roles
            .iter()
            .find_map(|role| self.roles.get(role).map(|def| def.visual_accent))
            .unwrap_or(VisualAccent::Consumer)
    }

    /// Parses and registers runtime role definitions from a JSON document
    /// (`{"roles": [{"name": "...", "parents": [...], "visual_accent": "provider"}, ...]}`).
    ///
    /// Existing roles with matching names are updated; other registered roles are preserved.
    ///
    /// # Errors
    /// Returns [`TypeError`] if the JSON document or any role entry is malformed.
    pub fn load_json_str(&mut self, raw: &str) -> Result<usize, TypeError> {
        let root = JsonValue::parse(raw).map_err(|_| TypeError::InvalidFormat {
            kind: "RoleRegistry",
            value: raw.chars().take(64).collect(),
            reason: "invalid JSON in role registry document",
        })?;
        let roles_arr = root
            .as_object()
            .and_then(|o| o.get("roles"))
            .and_then(JsonValue::as_array)
            .ok_or(TypeError::InvalidFormat {
                kind: "RoleRegistry",
                value: String::new(),
                reason: "expected top-level object with 'roles' array",
            })?;

        let mut parsed_defs = Vec::with_capacity(roles_arr.len());
        for entry in roles_arr {
            let obj = entry.as_object().ok_or(TypeError::InvalidFormat {
                kind: "RoleDefinition",
                value: String::new(),
                reason: "each role entry must be a JSON object",
            })?;
            let raw_name = obj
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or(TypeError::Empty { kind: "RoleName" })?;
            let name = RoleName::parse(raw_name)?;
            let parents = match obj.get("parents").and_then(JsonValue::as_array) {
                Some(arr) => arr
                    .iter()
                    .map(|p| {
                        let raw_parent = p
                            .as_str()
                            .ok_or(TypeError::Empty { kind: "RoleName" })?;
                        RoleName::parse(raw_parent)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                None => Vec::new(),
            };
            let accent_str = obj
                .get("visual_accent")
                .and_then(JsonValue::as_str)
                .unwrap_or("consumer");
            let visual_accent = VisualAccent::from_str(accent_str)?;
            parsed_defs.push(RoleDefinition {
                name,
                parents,
                visual_accent,
            });
        }

        let count = parsed_defs.len();
        for def in parsed_defs {
            self.register_role(def);
        }
        Ok(count)
    }

    /// Serializes all registered role definitions into canonical JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::from(r#"{"roles":["#);
        for (idx, def) in self.roles.values().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(r#"{"name":"#);
            write_escaped_str(&mut out, def.name.as_str());
            out.push_str(r#","parents":["#);
            for (p_idx, parent) in def.parents.iter().enumerate() {
                if p_idx > 0 {
                    out.push(',');
                }
                write_escaped_str(&mut out, parent.as_str());
            }
            out.push_str(r#"],"visual_accent":"#);
            write_escaped_str(&mut out, def.visual_accent.as_data_role());
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

/// Outcome recorded in the immutable audit ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditDecision {
    /// Action was authorized and executed.
    Allow,
    /// Action was denied by Cedar policy, delegation scope, or capability boundary.
    Deny,
    /// Action was rejected because its delegation or policy epoch was revoked.
    Revoked,
}

impl AuditDecision {
    /// Returns the lowercase wire label for this decision.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for AuditDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single immutable entry appended to `AuditLedger`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Monotonically increasing sequence number assigned by `AuditLedger`.
    pub sequence: u64,
    /// Unix epoch timestamp in seconds when the event was recorded.
    pub timestamp_unix: u64,
    /// Immediate actor id (user or agent).
    pub actor_id: String,
    /// Delegating human subject id, when applicable.
    pub subject_id: Option<String>,
    /// OBO delegation id, when applicable.
    pub delegation_id: Option<String>,
    /// Principal kind (`human`, `agent_autonomous`, `agent_obo`).
    pub principal_kind: String,
    /// Action evaluated or executed.
    pub action: ActionName,
    /// Resource identifier (e.g. dataset or entity id).
    pub resource: String,
    /// Authorization / execution decision.
    pub decision: AuditDecision,
    /// Matched Cedar policy IDs contributing to the decision.
    pub policy_ids: Vec<String>,
    /// Human-readable reason or denial diagnostic.
    pub reason: String,
    /// Optional W3C `trace-id` correlating all audit records emitted during a single request.
    pub trace_id: Option<String>,
    /// Lowercase hex SHA-256 hash of the preceding record (64 zeros for genesis).
    pub prev_hash: String,
    /// Lowercase hex SHA-256 tamper-evident hash covering this record and its `prev_hash`.
    pub record_hash: String,
}

impl AuditRecord {
    /// Computes the deterministic lowercase hex SHA-256 digest over this record's canonical fields:
    /// `"{sequence}|{prev_hash}|{timestamp_unix}|{actor_id}|{action}|{resource}|{decision}|{reason}"`.
    pub fn compute_hash(&self) -> String {
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.sequence,
            self.prev_hash,
            self.timestamp_unix,
            self.actor_id,
            self.action,
            self.resource,
            self.decision,
            self.reason,
        );
        hex_encode(&sha256(canonical.as_bytes()))
    }
}

/// Cryptographic integrity report produced by [`AuditLedger::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainReport {
    /// `true` if every record links cleanly to genesis/previous `record_hash` and matches its SHA-256 digest.
    pub valid: bool,
    /// Number of audit records verified.
    pub checked_records: usize,
    /// Hash of the latest record in the ledger (or 64-zero genesis hash if empty).
    pub head_hash: String,
    /// Sequence number of the first tampered or broken chain link, if any.
    pub first_broken_sequence: Option<u64>,
}

/// Optional durable sink invoked whenever `AuditLedger::record` appends an immutable entry
/// (for example, `PgAuditSink` persisting into `portico_kernel.audit_ledger`).
pub trait AuditSink: Send + Sync {
    /// Persists a finalized `AuditRecord` after it has been assigned a sequence and timestamp.
    fn write_record(&self, record: &AuditRecord);
}

type TraceIdProvider = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Thread-safe, append-only audit ledger (`portico_kernel.audit_ledger`) with optional durable sink
/// and optional W3C `trace-id` provider.
#[derive(Clone, Default)]
pub struct AuditLedger {
    records: Arc<RwLock<Vec<AuditRecord>>>,
    sink: Option<Arc<dyn AuditSink>>,
    trace_provider: Option<TraceIdProvider>,
}

impl fmt::Debug for AuditLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLedger")
            .field("len", &self.len())
            .field("has_sink", &self.sink.is_some())
            .field("has_trace_provider", &self.trace_provider.is_some())
            .finish_non_exhaustive()
    }
}

impl AuditLedger {
    /// Creates a new empty in-memory `AuditLedger`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all in-memory audit records (used strictly by `PORTICO_DEMO_MODE=1` ephemeral demo resets).
    pub fn clear_in_memory(&self) -> usize {
        let mut guard = self.records.write().expect("AuditLedger RwLock poisoned");
        let count = guard.len();
        guard.clear();
        count
    }

    /// Creates a new `AuditLedger` that dual-writes every appended `AuditRecord` to `sink`.
    pub fn with_sink(sink: Arc<dyn AuditSink>) -> Self {
        Self {
            records: Arc::new(RwLock::new(Vec::new())),
            sink: Some(sink),
            trace_provider: None,
        }
    }

    /// Attaches a dynamic trace-id provider (e.g. reading a request-scoped W3C `trace_id`)
    /// used to populate `AuditRecord::trace_id` automatically when unset.
    #[must_use]
    pub fn with_trace_provider(
        mut self,
        provider: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        self.trace_provider = Some(provider);
        self
    }

    /// Appends a pre-built `AuditRecord`, assigning the next monotonic sequence number,
    /// current Unix timestamp if `timestamp_unix == 0`, and active `trace_id` if unset,
    /// then forwards to the attached `AuditSink` (if any) after releasing the in-memory lock.
    pub fn record(&self, mut entry: AuditRecord) -> AuditRecord {
        if entry.trace_id.is_none()
            && let Some(provider) = &self.trace_provider
        {
            entry.trace_id = provider();
        }
        {
            let mut guard = self
                .records
                .write()
                .expect("AuditLedger RwLock poisoned");
            let next_seq = u64::try_from(guard.len()).unwrap_or(u64::MAX) + 1;
            entry.sequence = next_seq;
            if entry.timestamp_unix == 0 {
                entry.timestamp_unix = now_unix_secs();
            }
            entry.prev_hash = guard
                .last()
                .map_or_else(|| GENESIS_PREV_HASH.to_owned(), |prev| prev.record_hash.clone());
            entry.record_hash = entry.compute_hash();
            guard.push(entry.clone());
        }
        if let Some(sink) = &self.sink {
            sink.write_record(&entry);
        }
        entry
    }

    /// Convenience helper that constructs and appends an `AuditRecord` from a `Principal`.
    pub fn record_for_principal(
        &self,
        principal: &Principal,
        action: ActionName,
        resource: impl Into<String>,
        decision: AuditDecision,
        policy_ids: Vec<String>,
        reason: impl Into<String>,
    ) -> AuditRecord {
        self.record(AuditRecord {
            sequence: 0,
            timestamp_unix: 0,
            actor_id: principal.actor_id().to_owned(),
            subject_id: principal.subject_id().map(|u| u.as_str().to_owned()),
            delegation_id: principal.delegation_id().map(|d| d.as_str().to_owned()),
            principal_kind: principal.kind_label().to_owned(),
            action,
            resource: resource.into(),
            decision,
            policy_ids,
            reason: reason.into(),
            trace_id: None,
            prev_hash: String::new(),
            record_hash: String::new(),
        })
    }

    /// Recomputes every SHA-256 hash link in order across the ledger and reports
    /// whether the cryptographic audit chain is intact or identifies the first broken sequence.
    pub fn verify_chain(&self) -> AuditChainReport {
        let guard = self
            .records
            .read()
            .expect("AuditLedger RwLock poisoned");
        Self::verify_records(&guard)
    }

    /// Verifies the SHA-256 hash chain over any ordered slice of [`AuditRecord`]s.
    pub fn verify_records(records: &[AuditRecord]) -> AuditChainReport {
        let mut expected_prev = GENESIS_PREV_HASH;
        let mut first_broken_sequence = None;

        for rec in records {
            let recomputed = rec.compute_hash();
            if (rec.prev_hash != expected_prev || rec.record_hash != recomputed)
                && first_broken_sequence.is_none()
            {
                first_broken_sequence = Some(rec.sequence);
            }
            expected_prev = rec.record_hash.as_str();
        }

        let head_hash = records
            .last()
            .map_or_else(|| GENESIS_PREV_HASH.to_owned(), |rec| rec.record_hash.clone());

        AuditChainReport {
            valid: first_broken_sequence.is_none(),
            checked_records: records.len(),
            head_hash,
            first_broken_sequence,
        }
    }

    /// Returns a point-in-time snapshot clone of all recorded audit entries.
    pub fn snapshot(&self) -> Vec<AuditRecord> {
        self.records
            .read()
            .expect("AuditLedger RwLock poisoned")
            .clone()
    }

    /// Returns the number of recorded entries.
    pub fn len(&self) -> usize {
        self.records
            .read()
            .expect("AuditLedger RwLock poisoned")
            .len()
    }

    /// Returns true if no audit entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Serializes the full audit ledger snapshot into a valid JSON array.
    pub fn to_json(&self) -> String {
        Self::records_to_json(&self.snapshot())
    }

    /// Serializes any slice of `AuditRecord`s into a valid JSON array.
    pub fn records_to_json(entries: &[AuditRecord]) -> String {
        let mut out = String::from("[");
        for (idx, rec) in entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"sequence\":");
            out.push_str(&rec.sequence.to_string());
            out.push_str(",\"timestamp_unix\":");
            out.push_str(&rec.timestamp_unix.to_string());
            out.push_str(",\"actor_id\":");
            write_escaped_str(&mut out, &rec.actor_id);
            out.push_str(",\"subject_id\":");
            match &rec.subject_id {
                Some(s) => write_escaped_str(&mut out, s),
                None => out.push_str("null"),
            }
            out.push_str(",\"delegation_id\":");
            match &rec.delegation_id {
                Some(d) => write_escaped_str(&mut out, d),
                None => out.push_str("null"),
            }
            out.push_str(",\"principal_kind\":");
            write_escaped_str(&mut out, &rec.principal_kind);
            out.push_str(",\"action\":");
            write_escaped_str(&mut out, rec.action.as_str());
            out.push_str(",\"resource\":");
            write_escaped_str(&mut out, &rec.resource);
            out.push_str(",\"decision\":");
            write_escaped_str(&mut out, rec.decision.as_str());
            out.push_str(",\"policy_ids\":[");
            for (pidx, pid) in rec.policy_ids.iter().enumerate() {
                if pidx > 0 {
                    out.push(',');
                }
                write_escaped_str(&mut out, pid);
            }
            out.push_str("],\"reason\":");
            write_escaped_str(&mut out, &rec.reason);
            out.push_str(",\"trace_id\":");
            match &rec.trace_id {
                Some(tid) => write_escaped_str(&mut out, tid),
                None => out.push_str("null"),
            }
            out.push_str(",\"prev_hash\":");
            write_escaped_str(&mut out, &rec.prev_hash);
            out.push_str(",\"record_hash\":");
            write_escaped_str(&mut out, &rec.record_hash);
            out.push('}');
        }
        out.push(']');
        out
    }
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonValue;

    #[test]
    fn principal_accessors_cover_all_variants() {
        let human = Principal::Human(UserId::parse("alice").unwrap());
        assert_eq!(human.actor_id(), "alice");
        assert_eq!(human.subject_id().map(UserId::as_str), Some("alice"));
        assert_eq!(human.delegation_id(), None);
        assert!(!human.is_agent());

        let auto = Principal::AgentAutonomous {
            agent_id: AgentId::parse("bot-etl").unwrap(),
            owner_team: "platform".to_owned(),
        };
        assert_eq!(auto.actor_id(), "bot-etl");
        assert_eq!(auto.subject_id(), None);
        assert_eq!(auto.delegation_id(), None);
        assert!(auto.is_agent());

        let obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-1").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: DelegationId::parse("del-42").unwrap(),
            scopes: vec![ActionName::parse("QueryPaged").unwrap()],
        };
        assert_eq!(obo.actor_id(), "copilot-1");
        assert_eq!(obo.subject_id().map(UserId::as_str), Some("alice"));
        assert_eq!(obo.delegation_id().map(DelegationId::as_str), Some("del-42"));
        assert!(obo.is_agent());
    }

    #[test]
    fn role_registry_preloads_nine_portico_roles_and_resolves_inheritance() {
        let mut reg = RoleRegistry::default_portico();
        assert_eq!(reg.all_roles().count(), 9);

        let edg = RoleName::parse("enterprise_data_governor").unwrap();
        let dg = RoleName::parse("data_governor").unwrap();
        let effective = reg.effective_roles(std::slice::from_ref(&edg));
        assert!(effective.contains(&edg));
        assert!(effective.contains(&dg));
        assert_eq!(reg.visual_accent_for(&edg), VisualAccent::Owner);
        assert_eq!(reg.visual_accent_for(&edg).as_data_role(), "owner");

        // Arbitrary runtime extensibility + cycle protection
        let custom_a = RoleName::parse("emea_desk").unwrap();
        let custom_b = RoleName::parse("global_desk").unwrap();
        reg.register_role(RoleDefinition {
            name: custom_a.clone(),
            parents: vec![custom_b.clone()],
            visual_accent: VisualAccent::Creator,
        });
        reg.register_role(RoleDefinition {
            name: custom_b.clone(),
            parents: vec![custom_a.clone()], // intentional cycle
            visual_accent: VisualAccent::Consumer,
        });

        let expanded = reg.effective_roles(std::slice::from_ref(&custom_a));
        assert!(expanded.contains(&custom_a));
        assert!(expanded.contains(&custom_b));
        assert_eq!(reg.visual_accent_for(&custom_a), VisualAccent::Creator);
    }

    #[test]
    fn audit_ledger_records_and_serializes_valid_json() {
        let ledger = AuditLedger::new();
        let obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot").unwrap(),
            subject: UserId::parse("bob").unwrap(),
            delegation_id: DelegationId::parse("deleg-1").unwrap(),
            scopes: vec![ActionName::parse("QueryPaged").unwrap()],
        };
        let rec = ledger.record_for_principal(
            &obo,
            ActionName::parse("QueryPaged").unwrap(),
            "caspian.trades",
            AuditDecision::Allow,
            vec!["allow-table".to_owned()],
            "authorized",
        );
        assert_eq!(rec.sequence, 1);
        assert_eq!(ledger.len(), 1);

        let raw_json = ledger.to_json();
        let parsed = JsonValue::parse(&raw_json).expect("audit ledger JSON must be valid");
        let arr = parsed.as_array().expect("JSON array");
        assert_eq!(arr.len(), 1);
        let obj = arr[0].as_object().expect("JSON object");
        assert_eq!(obj["actor_id"].as_str(), Some("copilot"));
        assert_eq!(obj["subject_id"].as_str(), Some("bob"));
        assert_eq!(obj["delegation_id"].as_str(), Some("deleg-1"));
        assert_eq!(obj["decision"].as_str(), Some("allow"));
        assert_eq!(obj["prev_hash"].as_str(), Some(GENESIS_PREV_HASH));
        assert_eq!(obj["record_hash"].as_str(), Some(rec.record_hash.as_str()));
        assert_eq!(rec.record_hash.len(), 64);
    }

    #[test]
    fn audit_ledger_hash_chain_verifies_multi_record_and_detects_tampering() {
        let ledger = AuditLedger::new();

        // Empty ledger verifies cleanly at genesis.
        let empty_report = ledger.verify_chain();
        assert!(empty_report.valid);
        assert_eq!(empty_report.checked_records, 0);
        assert_eq!(empty_report.head_hash, "0".repeat(64));
        assert_eq!(empty_report.first_broken_sequence, None);

        let alice = Principal::Human(UserId::parse("alice").unwrap());
        let bob = Principal::Human(UserId::parse("bob").unwrap());
        let r1 = ledger.record_for_principal(
            &alice,
            ActionName::parse("QueryPaged").unwrap(),
            "caspian.trades",
            AuditDecision::Allow,
            vec!["p-1".to_owned()],
            "permitted",
        );
        let r2 = ledger.record_for_principal(
            &bob,
            ActionName::parse("Export").unwrap(),
            "caspian.trades",
            AuditDecision::Deny,
            vec!["p-2".to_owned()],
            "missing approval",
        );
        let r3 = ledger.record_for_principal(
            &alice,
            ActionName::parse("ViewDetail").unwrap(),
            "caspian.orders",
            AuditDecision::Allow,
            vec!["p-3".to_owned()],
            "ok",
        );

        assert_eq!(r1.prev_hash, "0".repeat(64));
        assert_eq!(r2.prev_hash, r1.record_hash);
        assert_eq!(r3.prev_hash, r2.record_hash);
        assert_eq!(r1.record_hash, r1.compute_hash());
        assert_eq!(r2.record_hash, r2.compute_hash());
        assert_eq!(r3.record_hash, r3.compute_hash());

        let valid_report = ledger.verify_chain();
        assert_eq!(
            valid_report,
            AuditChainReport {
                valid: true,
                checked_records: 3,
                head_hash: r3.record_hash.clone(),
                first_broken_sequence: None,
            }
        );

        // Tamper with record #2 in-place (altering decision/reason) -> verify_chain flags sequence 2!
        {
            let mut guard = ledger.records.write().unwrap();
            guard[1].reason = "forged-allow-reason".to_owned();
        }
        let tampered_report = ledger.verify_chain();
        assert!(!tampered_report.valid);
        assert_eq!(tampered_report.checked_records, 3);
        assert_eq!(tampered_report.first_broken_sequence, Some(2));

        // Restore record #2 and tamper with record #3's prev_hash -> verify_chain flags sequence 3!
        {
            let mut guard = ledger.records.write().unwrap();
            guard[1].reason = "missing approval".to_owned();
            guard[2].prev_hash = "f".repeat(64);
        }
        let broken_link_report = ledger.verify_chain();
        assert!(!broken_link_report.valid);
        assert_eq!(broken_link_report.checked_records, 3);
        assert_eq!(broken_link_report.first_broken_sequence, Some(3));
    }
}
