//! Parse-don't-validate domain newtypes for the `Portico` architecture.
//!
//! Every domain identifier encodes its invariants at construction time via
//! `parse(...) -> Result<Self, TypeError>`, `FromStr`, and `TryFrom<String>`,
//! keeping its inner `String` private so downstream code never re-validates.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use crate::json::JsonValue;

/// Validation error returned when parsing a `Portico` domain newtype fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeError {
    /// Input was empty or whitespace-only.
    Empty {
        /// Human-readable domain type name.
        kind: &'static str,
    },
    /// Input failed the domain type's structural or character invariant.
    InvalidFormat {
        /// Human-readable domain type name.
        kind: &'static str,
        /// Rejected raw input.
        value: String,
        /// Explanation of the violated invariant.
        reason: &'static str,
    },
}

impl fmt::Display for TypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty { kind } => write!(f, "{kind} cannot be empty"),
            Self::InvalidFormat {
                kind,
                value,
                reason,
            } => write!(f, "invalid {kind} '{value}': {reason}"),
        }
    }
}

impl std::error::Error for TypeError {}

macro_rules! define_validated_newtype {
    (
        $(#[$meta:meta])*
        $name:ident,
        kind = $kind:literal,
        validate = $validator:path
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Parses and validates a raw string into this domain type.
            pub fn parse(raw: impl AsRef<str>) -> Result<Self, TypeError> {
                let s = raw.as_ref();
                if s.is_empty() {
                    return Err(TypeError::Empty { kind: $kind });
                }
                match $validator(s) {
                    Ok(()) => Ok(Self(s.to_owned())),
                    Err(reason) => Err(TypeError::InvalidFormat {
                        kind: $kind,
                        value: s.to_owned(),
                        reason,
                    }),
                }
            }

            /// Returns the validated inner string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the newtype and returns the validated `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = TypeError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = TypeError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                if value.is_empty() {
                    return Err(TypeError::Empty { kind: $kind });
                }
                match $validator(&value) {
                    Ok(()) => Ok(Self(value)),
                    Err(reason) => Err(TypeError::InvalidFormat {
                        kind: $kind,
                        value,
                        reason,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $name {
            type Error = TypeError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }
    };
}

fn validate_slice_id(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if !(2..=41).contains(&bytes.len()) {
        return Err("must match [a-z][a-z0-9_]{1,40} (length 2..=41)");
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err("must start with a lowercase ASCII letter [a-z]");
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err("may only contain lowercase ASCII letters, digits, and '_'");
    }
    Ok(())
}

fn validate_widget_tag(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err("HTML custom element must start with a lowercase ASCII letter [a-z]");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err("HTML custom element may only contain lowercase ASCII letters, digits, and '-'");
    }
    if !bytes.contains(&b'-') {
        return Err("HTML custom element must contain at least one '-'");
    }
    Ok(())
}

use crate::constants::{
    MAX_KAFKA_TOPIC_BYTES, MAX_QUALIFIED_ID_BYTES, MAX_SLUG_ID_BYTES, MAX_URN_ID_BYTES,
};

fn validate_opaque_id(s: &str) -> Result<(), &'static str> {
    if s.len() > MAX_QUALIFIED_ID_BYTES {
        return Err("must be at most 128 bytes");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err("must contain only printable non-whitespace ASCII characters");
    }
    Ok(())
}

fn validate_role_name(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_SLUG_ID_BYTES {
        return Err("must be at most 64 bytes");
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err("must start with a lowercase ASCII letter [a-z]");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'-' | b':'))
    {
        return Err("may only contain lowercase ASCII letters, digits, '_', '-', or ':'");
    }
    Ok(())
}

fn validate_action_name(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_QUALIFIED_ID_BYTES {
        return Err("must be at most 128 bytes");
    }
    if !bytes[0].is_ascii_alphabetic() {
        return Err("must start with an ASCII letter");
    }
    if !bytes.iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(*b, b'_' | b':' | b'-' | b'.')
    }) {
        return Err("may only contain ASCII alphanumerics, '_', ':', '-', or '.'");
    }
    Ok(())
}

fn validate_dataset_id(s: &str) -> Result<(), &'static str> {
    if s.len() > MAX_QUALIFIED_ID_BYTES {
        return Err("must be at most 128 bytes");
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("must start with an ASCII letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-' | b':'))
    {
        return Err("may only contain ASCII alphanumerics, '_', '.', '-', or ':'");
    }
    Ok(())
}

fn validate_column_name(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_QUALIFIED_ID_BYTES {
        return Err("must be at most 128 bytes");
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err("must start with an ASCII letter or '_'");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err("may only contain ASCII alphanumerics and '_'");
    }
    Ok(())
}

fn validate_route_pattern(s: &str) -> Result<(), &'static str> {
    if !s.starts_with('/') {
        return Err("route pattern must start with '/'");
    }
    if !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("route pattern must contain only printable non-whitespace ASCII characters");
    }
    Ok(())
}

fn validate_topic_name(s: &str) -> Result<(), &'static str> {
    if s.len() > MAX_KAFKA_TOPIC_BYTES {
        return Err("Kafka topic name must be at most 249 bytes");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("Kafka topic name may only contain ASCII alphanumerics, '.', '_', or '-'");
    }
    Ok(())
}

fn validate_bus_topic(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_QUALIFIED_ID_BYTES {
        return Err("bus topic must be at most 128 bytes");
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err("bus topic must start with a lowercase ASCII letter");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err("bus topic may only contain lowercase ASCII letters, digits, '.', '_', or '-'");
    }
    if !bytes.contains(&b'.') || s.ends_with('.') || s.contains("..") {
        return Err("bus topic must be a dot-delimited namespaced identifier (e.g. 'portico.cmd.v1.approve')");
    }
    Ok(())
}

define_validated_newtype!(
    /// Vertical-slice identifier matching `[a-z][a-z0-9_]{1,40}`.
    SliceId,
    kind = "SliceId",
    validate = validate_slice_id
);

impl SliceId {
    /// Returns the dedicated `PostgreSQL` schema name (`slice_<id>`).
    pub fn postgres_schema(&self) -> String {
        format!("slice_{}", self.0)
    }

    /// Returns the mandatory Valkey/Redis key prefix (`portico:s:<id>:`).
    pub fn valkey_prefix(&self) -> String {
        format!("portico:s:{}:", self.0)
    }

    /// Returns the canonical versioned Kafka topic (`portico.<id>.<event>.v<version>`).
    pub fn kafka_topic(&self, event: &str, version: u16) -> String {
        format!("portico.{}.{event}.v{version}", self.0)
    }

    /// Returns the slice-scoped Kafka dead-letter queue topic (`portico.dlq.<id>`).
    pub fn kafka_dlq(&self) -> String {
        format!("portico.dlq.{}", self.0)
    }

    /// Returns the BFF mount path (`/mfe/<id>`).
    pub fn mount_path(&self) -> String {
        format!("/mfe/{}", self.0)
    }
}

define_validated_newtype!(
    /// Valid HTML custom element tag (lowercase ASCII, digits, `-`, containing `-`).
    WidgetTag,
    kind = "WidgetTag",
    validate = validate_widget_tag
);

define_validated_newtype!(
    /// Validated human user identifier.
    UserId,
    kind = "UserId",
    validate = validate_opaque_id
);

define_validated_newtype!(
    /// Validated AI/service agent identifier.
    AgentId,
    kind = "AgentId",
    validate = validate_opaque_id
);

define_validated_newtype!(
    /// Validated On-Behalf-Of (OBO) delegation identifier.
    DelegationId,
    kind = "DelegationId",
    validate = validate_opaque_id
);

define_validated_newtype!(
    /// Validated Cedar authorization role name.
    RoleName,
    kind = "RoleName",
    validate = validate_role_name
);

define_validated_newtype!(
    /// Validated Cedar action identifier (e.g. `QueryPaged` or `Action::QueryPaged`).
    ActionName,
    kind = "ActionName",
    validate = validate_action_name
);

impl ActionName {
    /// Returns the unqualified action name, stripping a leading `Action::` or `<ns>::Action::` prefix.
    pub fn short_name(&self) -> &str {
        if let Some(rest) = self.0.strip_prefix("Action::") {
            rest
        } else if let Some((_, rest)) = self.0.rsplit_once("::") {
            rest
        } else {
            &self.0
        }
    }

    /// Returns the optional slice namespace prefix if written as `<slice>::Action::<name>` or `<slice>::<name>`.
    pub fn slice_namespace(&self) -> Option<&str> {
        let (first, _) = self.0.split_once("::")?;
        (first != "Action").then_some(first)
    }

    /// Compares two action names by canonical name, treating `Action::X` and `X` as equivalent
    /// while preserving distinct slice namespaces.
    pub fn matches_action(&self, other: &Self) -> bool {
        if self.0 == other.0 {
            return true;
        }
        match (self.slice_namespace(), other.slice_namespace()) {
            (Some(a), Some(b)) => a == b && self.short_name() == other.short_name(),
            _ => self.short_name() == other.short_name(),
        }
    }
}

define_validated_newtype!(
    /// Validated dataset identifier (e.g. `caspian.trades`).
    DatasetId,
    kind = "DatasetId",
    validate = validate_dataset_id
);

impl DatasetId {
    /// Returns the dataset namespace prefix before `.` or `::`, or the full id if unqualified.
    pub fn namespace(&self) -> &str {
        self.0
            .split_once("::")
            .or_else(|| self.0.split_once('.'))
            .map_or(self.0.as_str(), |(ns, _)| ns)
    }
}

define_validated_newtype!(
    /// Validated dataset column identifier.
    ColumnName,
    kind = "ColumnName",
    validate = validate_column_name
);

define_validated_newtype!(
    /// Validated URL route pattern starting with `/`.
    RoutePattern,
    kind = "RoutePattern",
    validate = validate_route_pattern
);

define_validated_newtype!(
    /// Validated Kafka topic name.
    TopicName,
    kind = "TopicName",
    validate = validate_topic_name
);

define_validated_newtype!(
    /// Validated Control-Plane Bus topic name (e.g. `portico.cmd.v1.approve_access`).
    BusTopic,
    kind = "BusTopic",
    validate = validate_bus_topic
);

impl BusTopic {
    /// Returns true if this topic follows the `portico.cmd.` command convention.
    pub fn is_command(&self) -> bool {
        self.0.starts_with("portico.cmd.")
    }

    /// Returns true if this topic follows the `portico.query.` query convention.
    pub fn is_query(&self) -> bool {
        self.0.starts_with("portico.query.")
    }

    /// Returns true if this topic follows the `portico.event.` event convention.
    pub fn is_event(&self) -> bool {
        self.0.starts_with("portico.event.")
    }
}

fn validate_slug_id(s: &str) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_SLUG_ID_BYTES {
        return Err("must be at most 64 bytes");
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err("must start with a lowercase ASCII letter [a-z]");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'-'))
    {
        return Err("may only contain lowercase ASCII letters, digits, '_', or '-'");
    }
    Ok(())
}

fn validate_state_path(s: &str) -> Result<(), &'static str> {
    if s.len() > MAX_URN_ID_BYTES {
        return Err("state path must be at most 256 bytes");
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return Err("state path must consist of non-empty dot-separated [a-z0-9_]+ segments");
    }
    let valid = s.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    });
    if !valid {
        return Err("each state path segment must match [a-z0-9_]+");
    }
    Ok(())
}

define_validated_newtype!(
    /// Validated workflow definition identifier (e.g. `dataset_access_approval`).
    WorkflowDefId,
    kind = "WorkflowDefId",
    validate = validate_slug_id
);

define_validated_newtype!(
    /// Validated durable workflow instance identifier.
    WorkflowInstanceId,
    kind = "WorkflowInstanceId",
    validate = validate_opaque_id
);

define_validated_newtype!(
    /// Validated step identifier within a workflow definition.
    StepId,
    kind = "StepId",
    validate = validate_slug_id
);

define_validated_newtype!(
    /// Validated parallel branch identifier (e.g. `main`, `owner_review`).
    BranchId,
    kind = "BranchId",
    validate = validate_slug_id
);

impl BranchId {
    /// Returns the canonical root branch identifier (`main`).
    pub fn main() -> Self {
        Self("main".to_owned())
    }
}

define_validated_newtype!(
    /// Validated workflow task identifier.
    TaskId,
    kind = "TaskId",
    validate = validate_opaque_id
);

define_validated_newtype!(
    /// Validated workflow SLA/delay timer identifier.
    TimerId,
    kind = "TimerId",
    validate = validate_opaque_id
);

define_validated_newtype!(
    /// Validated declarative form schema identifier.
    FormSchemaId,
    kind = "FormSchemaId",
    validate = validate_slug_id
);

define_validated_newtype!(
    /// Validated declarative form field key.
    FieldKey,
    kind = "FieldKey",
    validate = validate_slug_id
);

define_validated_newtype!(
    /// Validated dotted workflow state path matching `[a-z0-9_]+(\.[a-z0-9_]+)*`.
    StatePath,
    kind = "StatePath",
    validate = validate_state_path
);

impl StatePath {
    /// Returns a lazy iterator over the dot-separated path segments.
    pub fn segments(&self) -> std::str::Split<'_, char> {
        self.0.split('.')
    }
}

define_validated_newtype!(
    /// Validated persona identifier (e.g. `data_owner`, `data_steward`, `data_governor`).
    PersonaId,
    kind = "PersonaId",
    validate = validate_slug_id
);

/// Strictly positive workflow definition version wrapping [`NonZeroU32`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkflowVersion(NonZeroU32);

impl WorkflowVersion {
    /// Constructs a `WorkflowVersion` from a `NonZeroU32`.
    pub const fn new(version: NonZeroU32) -> Self {
        Self(version)
    }

    /// Parses a positive integer into a `WorkflowVersion`, rejecting `0`.
    pub fn try_new(version: u32) -> Result<Self, TypeError> {
        NonZeroU32::new(version)
            .map(Self)
            .ok_or_else(|| TypeError::InvalidFormat {
                kind: "WorkflowVersion",
                value: version.to_string(),
                reason: "workflow version must be >= 1",
            })
    }

    /// Parses a decimal string into a `WorkflowVersion`, rejecting empty, non-numeric, or `0`.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, TypeError> {
        let s = raw.as_ref();
        if s.is_empty() {
            return Err(TypeError::Empty {
                kind: "WorkflowVersion",
            });
        }
        let parsed = s.parse::<u32>().map_err(|_| TypeError::InvalidFormat {
            kind: "WorkflowVersion",
            value: s.to_owned(),
            reason: "workflow version must be a positive integer >= 1",
        })?;
        Self::try_new(parsed)
    }

    /// Returns the numeric version (`>= 1`).
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Returns the underlying `NonZeroU32`.
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl fmt::Display for WorkflowVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

impl From<NonZeroU32> for WorkflowVersion {
    fn from(value: NonZeroU32) -> Self {
        Self(value)
    }
}

impl FromStr for WorkflowVersion {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<u32> for WorkflowVersion {
    type Error = TypeError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for WorkflowVersion {
    type Error = TypeError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for WorkflowVersion {
    type Error = TypeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// Domain-neutral organizational scope carried by principals, personas, and workflows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DomainScope {
    /// Enterprise-wide scope (matches all subordinate scopes).
    Enterprise,
    /// Single business/data domain scope (matches the domain and all of its sub-domains).
    Domain {
        /// Domain name (e.g. `"Capital Markets"`).
        domain: String,
    },
    /// Specific sub-domain scope within a parent domain.
    SubDomain {
        /// Parent domain name.
        domain: String,
        /// Sub-domain name (e.g. `"US Equities Execution"`).
        sub_domain: String,
    },
    /// Product creator/engineering portfolio scope.
    ProductPortfolio {
        /// Owning team or squad name.
        team: String,
        /// Data product identifiers owned by the portfolio.
        product_ids: Vec<String>,
    },
}

impl DomainScope {
    /// Returns `true` if a principal holding `self` satisfies a resource or task requiring `required`.
    pub fn matches_scope(&self, required: &Self) -> bool {
        match (self, required) {
            (Self::Enterprise, _) => true,
            (
                Self::Domain { domain },
                Self::Domain { domain: req_domain } | Self::SubDomain { domain: req_domain, .. },
            ) => domain == req_domain,
            (
                Self::SubDomain { domain, sub_domain },
                Self::SubDomain {
                    domain: req_domain,
                    sub_domain: req_sub_domain,
                },
            ) => domain == req_domain && sub_domain == req_sub_domain,
            (
                Self::ProductPortfolio { team, product_ids },
                Self::ProductPortfolio {
                    team: req_team,
                    product_ids: req_products,
                },
            ) => team == req_team && req_products.iter().all(|id| product_ids.contains(id)),
            _ => false,
        }
    }

    /// Returns a concise human-readable display label for UI badges and headers.
    pub fn label(&self) -> String {
        match self {
            Self::Enterprise => "Enterprise".to_owned(),
            Self::Domain { domain } => domain.clone(),
            Self::SubDomain { domain, sub_domain } => format!("{domain} / {sub_domain}"),
            Self::ProductPortfolio { team, .. } => format!("Portfolio: {team}"),
        }
    }

    /// Serializes this `DomainScope` into a JSON string.
    pub fn to_json_str(&self) -> String {
        self.to_json_value().to_compact_string()
    }

    /// Parses a `DomainScope` from a JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self, TypeError> {
        let value = JsonValue::parse(raw).map_err(|_| TypeError::InvalidFormat {
            kind: "DomainScope",
            value: raw.to_owned(),
            reason: "invalid JSON syntax",
        })?;
        Self::from_json_value(&value)
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        match self {
            Self::Enterprise => {
                map.insert("kind".to_owned(), JsonValue::String("enterprise".to_owned()));
            }
            Self::Domain { domain } => {
                map.insert("kind".to_owned(), JsonValue::String("domain".to_owned()));
                map.insert("domain".to_owned(), JsonValue::String(domain.clone()));
            }
            Self::SubDomain { domain, sub_domain } => {
                map.insert("kind".to_owned(), JsonValue::String("sub_domain".to_owned()));
                map.insert("domain".to_owned(), JsonValue::String(domain.clone()));
                map.insert(
                    "sub_domain".to_owned(),
                    JsonValue::String(sub_domain.clone()),
                );
            }
            Self::ProductPortfolio { team, product_ids } => {
                map.insert(
                    "kind".to_owned(),
                    JsonValue::String("product_portfolio".to_owned()),
                );
                map.insert("team".to_owned(), JsonValue::String(team.clone()));
                map.insert(
                    "product_ids".to_owned(),
                    JsonValue::Array(product_ids.iter().cloned().map(JsonValue::String).collect()),
                );
            }
        }
        JsonValue::Object(map)
    }

    pub(crate) fn from_json_value(value: &JsonValue) -> Result<Self, TypeError> {
        let map = value.as_object().ok_or_else(|| TypeError::InvalidFormat {
            kind: "DomainScope",
            value: value.to_compact_string(),
            reason: "expected JSON object",
        })?;
        let kind = map
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| TypeError::InvalidFormat {
                kind: "DomainScope",
                value: value.to_compact_string(),
                reason: "missing string field 'kind'",
            })?;
        match kind {
            "enterprise" => Ok(Self::Enterprise),
            "domain" => {
                let domain = req_non_empty_field(map, "domain", value)?;
                Ok(Self::Domain { domain })
            }
            "sub_domain" => {
                let domain = req_non_empty_field(map, "domain", value)?;
                let sub_domain = req_non_empty_field(map, "sub_domain", value)?;
                Ok(Self::SubDomain { domain, sub_domain })
            }
            "product_portfolio" => {
                let team = req_non_empty_field(map, "team", value)?;
                let product_ids = match map.get("product_ids") {
                    None | Some(JsonValue::Null) => Vec::new(),
                    Some(JsonValue::Array(items)) => items
                        .iter()
                        .map(|item| {
                            item.as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| TypeError::InvalidFormat {
                                    kind: "DomainScope",
                                    value: value.to_compact_string(),
                                    reason: "product_ids entries must be strings",
                                })
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    Some(_) => {
                        return Err(TypeError::InvalidFormat {
                            kind: "DomainScope",
                            value: value.to_compact_string(),
                            reason: "product_ids must be an array of strings",
                        });
                    }
                };
                Ok(Self::ProductPortfolio { team, product_ids })
            }
            _ => Err(TypeError::InvalidFormat {
                kind: "DomainScope",
                value: kind.to_owned(),
                reason: "unknown DomainScope kind",
            }),
        }
    }
}

fn req_non_empty_field(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    whole: &JsonValue,
) -> Result<String, TypeError> {
    let val = map
        .get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| TypeError::InvalidFormat {
            kind: "DomainScope",
            value: whole.to_compact_string(),
            reason: "missing or empty required string field",
        })?;
    Ok(val.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_id_validates_and_derives_scoped_resources() {
        let id = SliceId::parse("access_requests").expect("valid slice id");
        assert_eq!(id.as_str(), "access_requests");
        assert_eq!(id.postgres_schema(), "slice_access_requests");
        assert_eq!(id.valkey_prefix(), "portico:s:access_requests:");
        assert_eq!(
            id.kafka_topic("approved", 1),
            "portico.access_requests.approved.v1"
        );
        assert_eq!(id.kafka_dlq(), "portico.dlq.access_requests");
        assert_eq!(id.mount_path(), "/mfe/access_requests");

        assert!(SliceId::parse("a").is_err());
        assert!(SliceId::parse("1abc").is_err());
        assert!(SliceId::parse("BadCase").is_err());
        assert!(SliceId::parse("has-dash").is_err());
        assert!(SliceId::parse("").is_err());
        assert!(SliceId::parse("a".repeat(42)).is_err());
    }

    #[test]
    fn widget_tag_requires_custom_element_format() {
        let tag = WidgetTag::parse("portico-access-request-card").expect("valid tag");
        assert_eq!(tag.as_str(), "portico-access-request-card");

        assert!(WidgetTag::parse("div").is_err());
        assert!(WidgetTag::parse("Portico-Card").is_err());
        assert!(WidgetTag::parse("1-widget").is_err());
        assert!(WidgetTag::parse("portico_widget").is_err());
    }

    #[test]
    fn action_name_normalization_and_namespace() {
        let short = ActionName::parse("QueryPaged").expect("valid");
        let qualified = ActionName::parse("Action::QueryPaged").expect("valid");
        let scoped = ActionName::parse("access_requests::ApproveAccess").expect("valid");

        assert!(short.matches_action(&qualified));
        assert_eq!(qualified.short_name(), "QueryPaged");
        assert_eq!(qualified.slice_namespace(), None);
        assert_eq!(scoped.slice_namespace(), Some("access_requests"));
        assert_eq!(scoped.short_name(), "ApproveAccess");
    }

    #[test]
    fn remaining_newtypes_parse_and_reject_invalid() {
        assert_eq!(
            UserId::try_from("alice@corp".to_owned()).unwrap().as_str(),
            "alice@corp"
        );
        assert!(UserId::parse("has space").is_err());

        assert!("agent-copilot-1".parse::<AgentId>().is_ok());
        assert!("deleg-991".parse::<DelegationId>().is_ok());
        assert!("enterprise_data_governor".parse::<RoleName>().is_ok());
        assert!("BadRole".parse::<RoleName>().is_err());
        assert!("caspian.trades".parse::<DatasetId>().is_ok());
        assert_eq!(
            DatasetId::parse("caspian.trades").unwrap().namespace(),
            "caspian"
        );
        assert!("fee_bps".parse::<ColumnName>().is_ok());
        assert!("1bad_col".parse::<ColumnName>().is_err());
        assert!("/govern/access-requests/:id".parse::<RoutePattern>().is_ok());
        assert!("govern/no-leading-slash".parse::<RoutePattern>().is_err());
        assert!("portico.access_requests.approved.v1".parse::<TopicName>().is_ok());

        let bus = BusTopic::parse("portico.cmd.v1.approve_access").expect("valid bus topic");
        assert!(bus.is_command());
        assert!(!bus.is_event());
        assert!(BusTopic::parse("nodot").is_err());
    }

    #[test]
    fn workflow_and_persona_newtypes_validate_strictly() {
        assert_eq!(
            WorkflowDefId::parse("dataset_access_approval")
                .unwrap()
                .as_str(),
            "dataset_access_approval"
        );
        assert!(WorkflowDefId::parse("BadDef").is_err());
        assert!(WorkflowDefId::parse("").is_err());

        let ver = WorkflowVersion::parse("2").expect("valid version");
        assert_eq!(ver.get(), 2);
        assert_eq!(ver.to_string(), "2");
        assert_eq!(WorkflowVersion::try_from(3).unwrap().get(), 3);
        assert!(WorkflowVersion::try_new(0).is_err());
        assert!(WorkflowVersion::parse("0").is_err());
        assert!(WorkflowVersion::parse("-1").is_err());
        assert!(WorkflowVersion::parse("").is_err());

        assert!("wf-inst-001".parse::<WorkflowInstanceId>().is_ok());
        assert!(WorkflowInstanceId::parse("has space").is_err());
        assert!("owner_approval".parse::<StepId>().is_ok());
        assert!("BadStep".parse::<StepId>().is_err());
        assert_eq!(BranchId::main().as_str(), "main");
        assert!("owner_branch".parse::<BranchId>().is_ok());
        assert!("task-001".parse::<TaskId>().is_ok());
        assert!("timer-001".parse::<TimerId>().is_ok());
        assert!("access_request_form".parse::<FormSchemaId>().is_ok());
        assert!("justification".parse::<FieldKey>().is_ok());
        assert!("data_steward".parse::<PersonaId>().is_ok());
        assert!(PersonaId::parse("1persona").is_err());

        let path = StatePath::parse("request.dataset_01.tier").expect("valid state path");
        assert_eq!(
            path.segments().collect::<Vec<_>>(),
            vec!["request", "dataset_01", "tier"]
        );
        assert!(StatePath::parse(".leading").is_err());
        assert!(StatePath::parse("trailing.").is_err());
        assert!(StatePath::parse("double..dot").is_err());
        assert!(StatePath::parse("BadCase.path").is_err());
        assert!(StatePath::parse("has-dash").is_err());
    }

    #[test]
    fn domain_scope_hierarchy_labels_and_json_roundtrip() {
        let enterprise = DomainScope::Enterprise;
        let cap_markets = DomainScope::Domain {
            domain: "Capital Markets".to_owned(),
        };
        let equities = DomainScope::SubDomain {
            domain: "Capital Markets".to_owned(),
            sub_domain: "US Equities Execution".to_owned(),
        };
        let fixed_income = DomainScope::SubDomain {
            domain: "Capital Markets".to_owned(),
            sub_domain: "Fixed Income".to_owned(),
        };
        let portfolio = DomainScope::ProductPortfolio {
            team: "Quant Data Eng".to_owned(),
            product_ids: vec![
                "caspian.trades".to_owned(),
                "venue_depth.book".to_owned(),
            ],
        };
        let sub_portfolio = DomainScope::ProductPortfolio {
            team: "Quant Data Eng".to_owned(),
            product_ids: vec!["venue_depth.book".to_owned()],
        };

        assert!(enterprise.matches_scope(&enterprise));
        assert!(enterprise.matches_scope(&cap_markets));
        assert!(enterprise.matches_scope(&equities));
        assert!(enterprise.matches_scope(&portfolio));

        assert!(!cap_markets.matches_scope(&enterprise));
        assert!(cap_markets.matches_scope(&cap_markets));
        assert!(cap_markets.matches_scope(&equities));
        assert!(!cap_markets.matches_scope(&portfolio));

        assert!(!equities.matches_scope(&cap_markets));
        assert!(equities.matches_scope(&equities));
        assert!(!equities.matches_scope(&fixed_income));

        assert!(portfolio.matches_scope(&sub_portfolio));
        assert!(!sub_portfolio.matches_scope(&portfolio));

        assert_eq!(enterprise.label(), "Enterprise");
        assert_eq!(cap_markets.label(), "Capital Markets");
        assert_eq!(equities.label(), "Capital Markets / US Equities Execution");
        assert_eq!(portfolio.label(), "Portfolio: Quant Data Eng");

        for scope in [&enterprise, &cap_markets, &equities, &portfolio] {
            let json = scope.to_json_str();
            let parsed = DomainScope::from_json_str(&json).expect("roundtrip domain scope");
            assert_eq!(&parsed, scope);
        }
        assert!(DomainScope::from_json_str(r#"{"kind":"unknown"}"#).is_err());
    }
}
