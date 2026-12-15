//! Zero-dependency, type-driven Feature Flag domain model and deterministic layered evaluator.
//!
//! Designed with idiomatic functional Rust ("Parse, Don't Validate" + ADTs):
//! - [`FlagKey`] and [`RolloutPercentage`] enforce syntax and range invariants at construction.
//! - [`FlagState`] (`Disabled | Enabled | Rollout(RolloutPercentage)`) makes contradictory
//!   enabled/percentage combinations unrepresentable.
//! - [`evaluate_flag`] evaluates layered targeting in strict deterministic precedence:
//!   `KillSwitch` -> `EnvOverride` -> `PrincipalOverride` -> `RoleOverride` ->
//!   `TenantOverride` -> `GlobalDefault` (with FNV-1a bucket hashing for `%` rollouts),
//!   failing closed (`UnknownFlagFailClosed`) for unregistered flags.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::json::{JsonParseError, JsonValue};
use crate::types::RoleName;

/// Maximum length of a validated [`FlagKey`].
pub const MAX_FLAG_KEY_LEN: usize = 64;

/// Maximum valid rollout percentage (`100`).
pub const MAX_ROLLOUT_PCT: u8 = 100;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Validation or deserialization error for feature flag definitions and overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureFlagError {
    EmptyKey,
    KeyTooLong { len: usize, max: usize },
    InvalidKey(String),
    InvalidPercentage(u8),
    InvalidState(String),
    InvalidScope(String),
    Json(String),
}

impl fmt::Display for FeatureFlagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => write!(f, "feature flag key cannot be empty"),
            Self::KeyTooLong { len, max } => {
                write!(f, "feature flag key length {len} exceeds maximum {max}")
            }
            Self::InvalidKey(raw) => write!(
                f,
                "feature flag key '{raw}' must start with a lowercase ASCII letter and contain only [a-z0-9._-] without '..'"
            ),
            Self::InvalidPercentage(pct) => {
                write!(f, "rollout percentage {pct} must be in 0..={MAX_ROLLOUT_PCT}")
            }
            Self::InvalidState(raw) => write!(
                f,
                "invalid feature flag state '{raw}' (expected 'enabled', 'disabled', or 'rollout:<0-100>')"
            ),
            Self::InvalidScope(raw) => write!(
                f,
                "invalid feature flag scope '{raw}' (expected 'slice_route', 'ui_surface', or 'api_capability')"
            ),
            Self::Json(msg) => write!(f, "feature flag JSON error: {msg}"),
        }
    }
}

impl std::error::Error for FeatureFlagError {}

impl From<JsonParseError> for FeatureFlagError {
    fn from(err: JsonParseError) -> Self {
        Self::Json(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Validated Newtypes
// ---------------------------------------------------------------------------

/// Validated lowercase dotted feature flag key (e.g. `slice.semantic_layer`, `ui.copilot_drawer`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlagKey(String);

impl FlagKey {
    /// Parses and validates a feature flag key at system boundaries.
    pub fn parse(raw: &str) -> Result<Self, FeatureFlagError> {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err(FeatureFlagError::EmptyKey);
        }
        if trimmed.len() > MAX_FLAG_KEY_LEN {
            return Err(FeatureFlagError::KeyTooLong {
                len: trimmed.len(),
                max: MAX_FLAG_KEY_LEN,
            });
        }
        let mut chars = trimmed.chars();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
        let rest_ok = chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'));
        if !first_ok
            || !rest_ok
            || trimmed.contains("..")
            || trimmed.ends_with('.')
            || trimmed.ends_with('-')
        {
            return Err(FeatureFlagError::InvalidKey(raw.to_owned()));
        }
        Ok(Self(trimmed))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for FlagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for FlagKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for FlagKey {
    type Err = FeatureFlagError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for FlagKey {
    type Error = FeatureFlagError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// Validated deterministic rollout percentage in `0..=100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RolloutPercentage(u8);

impl RolloutPercentage {
    pub fn new(pct: u8) -> Result<Self, FeatureFlagError> {
        if pct > MAX_ROLLOUT_PCT {
            return Err(FeatureFlagError::InvalidPercentage(pct));
        }
        Ok(Self(pct))
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for RolloutPercentage {
    type Error = FeatureFlagError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for RolloutPercentage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}%", self.0)
    }
}

// ---------------------------------------------------------------------------
// ADTs
// ---------------------------------------------------------------------------

/// Portal layer governed by a feature flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlagScope {
    /// Controls visibility and routing of a vertical slice / navigation entry.
    SliceRoute,
    /// Controls visibility of an in-page UI tab, drawer, widget, or section.
    UiSurface,
    /// Controls availability of a backend API endpoint or AI Copilot MCP tool.
    ApiCapability,
}

impl FlagScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SliceRoute => "slice_route",
            Self::UiSurface => "ui_surface",
            Self::ApiCapability => "api_capability",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SliceRoute => "Slice / Route",
            Self::UiSurface => "UI Surface",
            Self::ApiCapability => "API / MCP",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, FeatureFlagError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "slice_route" | "slice" | "route" => Ok(Self::SliceRoute),
            "ui_surface" | "ui" | "widget" => Ok(Self::UiSurface),
            "api_capability" | "api" | "mcp" => Ok(Self::ApiCapability),
            _ => Err(FeatureFlagError::InvalidScope(raw.to_owned())),
        }
    }
}

impl fmt::Display for FlagScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target state of a feature flag or targeting rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagState {
    Disabled,
    Enabled,
    Rollout(RolloutPercentage),
}

impl FlagState {
    /// Parses `"enabled"`/`"on"`/`"true"`, `"disabled"`/`"off"`/`"false"`, or `"rollout:50"`/`"50%"`.
    pub fn parse(raw: &str) -> Result<Self, FeatureFlagError> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "enabled" | "on" | "true" | "1" => Ok(Self::Enabled),
            "disabled" | "off" | "false" | "0" => Ok(Self::Disabled),
            _ => {
                let pct_str = norm
                    .strip_prefix("rollout:")
                    .or_else(|| norm.strip_suffix('%'))
                    .ok_or_else(|| FeatureFlagError::InvalidState(raw.to_owned()))?;
                let pct: u8 = pct_str
                    .trim()
                    .parse()
                    .map_err(|_| FeatureFlagError::InvalidState(raw.to_owned()))?;
                Ok(Self::Rollout(RolloutPercentage::new(pct)?))
            }
        }
    }

    /// Canonical wire string (`"enabled"`, `"disabled"`, or `"rollout:<pct>"`).
    #[must_use]
    pub fn to_wire_string(self) -> String {
        match self {
            Self::Disabled => "disabled".to_owned(),
            Self::Enabled => "enabled".to_owned(),
            Self::Rollout(pct) => format!("rollout:{}", pct.get()),
        }
    }

    /// Concise human-readable badge label (`"ON"`, `"OFF"`, or `"50%"`).
    #[must_use]
    pub fn badge_label(self) -> String {
        match self {
            Self::Disabled => "OFF".to_owned(),
            Self::Enabled => "ON".to_owned(),
            Self::Rollout(pct) => format!("{}%", pct.get()),
        }
    }
}

impl fmt::Display for FlagState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire_string())
    }
}

/// Layered targeting rules attached to a feature flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagTargeting {
    pub default_state: FlagState,
    pub kill_switch: bool,
    pub tenant_overrides: BTreeMap<String, FlagState>,
    pub role_overrides: BTreeMap<String, FlagState>,
    pub principal_overrides: BTreeMap<String, bool>,
}

impl Default for FlagTargeting {
    fn default() -> Self {
        Self {
            default_state: FlagState::Disabled,
            kill_switch: false,
            tenant_overrides: BTreeMap::new(),
            role_overrides: BTreeMap::new(),
            principal_overrides: BTreeMap::new(),
        }
    }
}

/// Complete governed feature flag definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureFlagDef {
    pub key: FlagKey,
    pub label: String,
    pub description: String,
    pub scope: FlagScope,
    pub targeting: FlagTargeting,
    pub updated_by: String,
    pub updated_at_unix: u64,
}

impl FeatureFlagDef {
    #[must_use]
    pub fn new(
        key: FlagKey,
        label: impl Into<String>,
        description: impl Into<String>,
        scope: FlagScope,
        default_state: FlagState,
    ) -> Self {
        Self {
            key,
            label: label.into(),
            description: description.into(),
            scope,
            targeting: FlagTargeting {
                default_state,
                ..FlagTargeting::default()
            },
            updated_by: "system".to_owned(),
            updated_at_unix: 0,
        }
    }

    /// Serializes this flag definition to a [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let tenant_map = self
            .targeting
            .tenant_overrides
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.to_wire_string())))
            .collect();
        let role_map = self
            .targeting
            .role_overrides
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.to_wire_string())))
            .collect();
        let principal_map = self
            .targeting
            .principal_overrides
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Bool(*v)))
            .collect();

        let mut obj = BTreeMap::new();
        obj.insert("key".to_owned(), JsonValue::String(self.key.as_str().to_owned()));
        obj.insert("label".to_owned(), JsonValue::String(self.label.clone()));
        obj.insert(
            "description".to_owned(),
            JsonValue::String(self.description.clone()),
        );
        obj.insert(
            "scope".to_owned(),
            JsonValue::String(self.scope.as_str().to_owned()),
        );
        obj.insert(
            "default_state".to_owned(),
            JsonValue::String(self.targeting.default_state.to_wire_string()),
        );
        obj.insert(
            "kill_switch".to_owned(),
            JsonValue::Bool(self.targeting.kill_switch),
        );
        obj.insert("tenant_overrides".to_owned(), JsonValue::Object(tenant_map));
        obj.insert("role_overrides".to_owned(), JsonValue::Object(role_map));
        obj.insert(
            "principal_overrides".to_owned(),
            JsonValue::Object(principal_map),
        );
        obj.insert(
            "updated_by".to_owned(),
            JsonValue::String(self.updated_by.clone()),
        );
        #[allow(clippy::cast_precision_loss)]
        let updated_num = self.updated_at_unix as f64;
        obj.insert("updated_at_unix".to_owned(), JsonValue::Number(updated_num));
        JsonValue::Object(obj)
    }

    /// Parses a [`FeatureFlagDef`] from a [`JsonValue`] object.
    pub fn from_json_value(val: &JsonValue) -> Result<Self, FeatureFlagError> {
        let obj = val
            .as_object()
            .ok_or_else(|| FeatureFlagError::Json("expected flag JSON object".to_owned()))?;
        let key_str = obj
            .get("key")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| FeatureFlagError::Json("missing string field 'key'".to_owned()))?;
        let key = FlagKey::parse(key_str)?;
        let label = obj
            .get("label")
            .and_then(JsonValue::as_str)
            .unwrap_or(key.as_str())
            .to_owned();
        let description = obj
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let scope = obj
            .get("scope")
            .and_then(JsonValue::as_str)
            .map_or(Ok(FlagScope::UiSurface), FlagScope::parse)?;
        let default_state = obj
            .get("default_state")
            .and_then(JsonValue::as_str)
            .map_or(Ok(FlagState::Disabled), FlagState::parse)?;
        let kill_switch = obj
            .get("kill_switch")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let parse_state_map = |field: &str| -> Result<BTreeMap<String, FlagState>, FeatureFlagError> {
            let Some(raw_map) = obj.get(field) else {
                return Ok(BTreeMap::new());
            };
            let map = raw_map.as_object().ok_or_else(|| {
                FeatureFlagError::Json(format!("field '{field}' must be an object"))
            })?;
            map.iter()
                .map(|(k, v)| {
                    let s = v.as_str().ok_or_else(|| {
                        FeatureFlagError::Json(format!(
                            "override '{k}' in '{field}' must be a state string"
                        ))
                    })?;
                    Ok((k.trim().to_ascii_lowercase(), FlagState::parse(s)?))
                })
                .collect()
        };

        let tenant_overrides = parse_state_map("tenant_overrides")?;
        let role_overrides = parse_state_map("role_overrides")?;
        let principal_overrides = match obj.get("principal_overrides") {
            None => BTreeMap::new(),
            Some(raw_map) => {
                let map = raw_map.as_object().ok_or_else(|| {
                    FeatureFlagError::Json("field 'principal_overrides' must be an object".to_owned())
                })?;
                map.iter()
                    .map(|(k, v)| {
                        let b = v.as_bool().ok_or_else(|| {
                            FeatureFlagError::Json(format!(
                                "principal override '{k}' must be a boolean"
                            ))
                        })?;
                        Ok((k.trim().to_ascii_lowercase(), b))
                    })
                    .collect::<Result<BTreeMap<_, _>, FeatureFlagError>>()?
            }
        };

        let updated_by = obj
            .get("updated_by")
            .and_then(JsonValue::as_str)
            .unwrap_or("system")
            .to_owned();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let updated_at_unix = obj
            .get("updated_at_unix")
            .and_then(JsonValue::as_f64)
            .filter(|n| *n >= 0.0)
            .map_or(0, |n| n as u64);

        Ok(Self {
            key,
            label,
            description,
            scope,
            targeting: FlagTargeting {
                default_state,
                kill_switch,
                tenant_overrides,
                role_overrides,
                principal_overrides,
            },
            updated_by,
            updated_at_unix,
        })
    }
}

/// Caller context passed into [`evaluate_flag`].
#[derive(Debug, Clone, Copy)]
pub struct FlagEvalContext<'a> {
    pub tenant_id: &'a str,
    pub principal_slug: &'a str,
    pub actor_id: &'a str,
    pub effective_roles: &'a [RoleName],
}

/// Exact reason a feature flag evaluated to `true` or `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlagMatchReason {
    KillSwitch,
    EnvOverride {
        state: FlagState,
    },
    PrincipalOverride {
        principal: String,
        enabled: bool,
    },
    RoleOverride {
        role: String,
        state: FlagState,
    },
    TenantOverride {
        tenant: String,
        state: FlagState,
    },
    RolloutBucket {
        layer: &'static str,
        bucket: u8,
        percentage: u8,
    },
    GlobalDefault {
        state: FlagState,
    },
    UnknownFlagFailClosed,
}

impl FlagMatchReason {
    /// Human-readable single-line explanation for Ops evaluator & audit trails.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::KillSwitch => "kill_switch (forced OFF)".to_owned(),
            Self::EnvOverride { state } => format!("env_override ({})", state.to_wire_string()),
            Self::PrincipalOverride { principal, enabled } => {
                format!(
                    "principal_override:{principal} ({})",
                    if *enabled { "ON" } else { "OFF" }
                )
            }
            Self::RoleOverride { role, state } => {
                format!("role_override:{role} ({})", state.to_wire_string())
            }
            Self::TenantOverride { tenant, state } => {
                format!("tenant_override:{tenant} ({})", state.to_wire_string())
            }
            Self::RolloutBucket {
                layer,
                bucket,
                percentage,
            } => format!("{layer}_rollout (bucket {bucket} / {percentage}%)"),
            Self::GlobalDefault { state } => {
                format!("global_default ({})", state.to_wire_string())
            }
            Self::UnknownFlagFailClosed => "unknown_flag (fail-closed OFF)".to_owned(),
        }
    }
}

/// Result of evaluating a single feature flag for a [`FlagEvalContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagEvaluation {
    pub key: String,
    pub enabled: bool,
    pub reason: FlagMatchReason,
}

// ---------------------------------------------------------------------------
// Deterministic Evaluator & Env Parser
// ---------------------------------------------------------------------------

/// Computes a deterministic rollout bucket in `0..=99` using FNV-1a 64-bit hashing.
#[must_use]
pub fn deterministic_rollout_bucket(flag_key: &str, tenant_id: &str, actor_id: &str) -> u8 {
    let mut hash = FNV1A_OFFSET_BASIS;
    for part in [flag_key, ":", tenant_id, ":", actor_id] {
        for &byte in part.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV1A_PRIME);
        }
    }
    #[allow(clippy::cast_possible_truncation)]
    let bucket = (hash % u64::from(MAX_ROLLOUT_PCT)) as u8;
    bucket
}

fn eval_state_at_layer(
    flag_key: &str,
    ctx: &FlagEvalContext<'_>,
    state: FlagState,
    layer: &'static str,
    direct_reason: FlagMatchReason,
) -> FlagEvaluation {
    match state {
        FlagState::Disabled => FlagEvaluation {
            key: flag_key.to_owned(),
            enabled: false,
            reason: direct_reason,
        },
        FlagState::Enabled => FlagEvaluation {
            key: flag_key.to_owned(),
            enabled: true,
            reason: direct_reason,
        },
        FlagState::Rollout(pct) => {
            let bucket = deterministic_rollout_bucket(flag_key, ctx.tenant_id, ctx.actor_id);
            FlagEvaluation {
                key: flag_key.to_owned(),
                enabled: bucket < pct.get(),
                reason: FlagMatchReason::RolloutBucket {
                    layer,
                    bucket,
                    percentage: pct.get(),
                },
            }
        }
    }
}

/// Evaluates a feature flag with strict deterministic layered precedence:
/// `KillSwitch` -> `EnvOverride` -> `PrincipalOverride` -> `RoleOverride` ->
/// `TenantOverride` -> `GlobalDefault`.
#[must_use]
pub fn evaluate_flag(
    def: &FeatureFlagDef,
    ctx: &FlagEvalContext<'_>,
    env_override: Option<FlagState>,
) -> FlagEvaluation {
    let key = def.key.as_str();

    // 1. Emergency Kill Switch always wins.
    if def.targeting.kill_switch {
        return FlagEvaluation {
            key: key.to_owned(),
            enabled: false,
            reason: FlagMatchReason::KillSwitch,
        };
    }

    // 2. Environment override (`PORTICO_FEATURE_FLAGS`) wins over stored targeting.
    if let Some(env_state) = env_override {
        return eval_state_at_layer(
            key,
            ctx,
            env_state,
            "env",
            FlagMatchReason::EnvOverride { state: env_state },
        );
    }

    // 3. Principal override (exact slug or actor_id match).
    let slug_lower = ctx.principal_slug.trim().to_ascii_lowercase();
    let actor_lower = ctx.actor_id.trim().to_ascii_lowercase();
    if let Some(&enabled) = def
        .targeting
        .principal_overrides
        .get(&slug_lower)
        .or_else(|| def.targeting.principal_overrides.get(&actor_lower))
    {
        let matched = if def.targeting.principal_overrides.contains_key(&slug_lower) {
            slug_lower
        } else {
            actor_lower
        };
        return FlagEvaluation {
            key: key.to_owned(),
            enabled,
            reason: FlagMatchReason::PrincipalOverride {
                principal: matched,
                enabled,
            },
        };
    }

    // 4. Role / Persona overrides (checked against effective roles; explicit Disabled fails closed).
    let mut matched_roles: Vec<(&str, FlagState)> = ctx
        .effective_roles
        .iter()
        .filter_map(|role| {
            def.targeting
                .role_overrides
                .get(role.as_str())
                .map(|&st| (role.as_str(), st))
        })
        .collect();
    matched_roles.sort_by_key(|(role_name, _)| *role_name);

    if let Some((denied_role, _)) = matched_roles
        .iter()
        .find(|(_, st)| matches!(st, FlagState::Disabled))
    {
        return FlagEvaluation {
            key: key.to_owned(),
            enabled: false,
            reason: FlagMatchReason::RoleOverride {
                role: (*denied_role).to_owned(),
                state: FlagState::Disabled,
            },
        };
    }
    if let Some((allowed_role, state)) = matched_roles.first() {
        return eval_state_at_layer(
            key,
            ctx,
            *state,
            "role",
            FlagMatchReason::RoleOverride {
                role: (*allowed_role).to_owned(),
                state: *state,
            },
        );
    }

    // 5. Tenant override.
    let tenant_lower = ctx.tenant_id.trim().to_ascii_lowercase();
    if let Some(&tenant_state) = def.targeting.tenant_overrides.get(&tenant_lower) {
        return eval_state_at_layer(
            key,
            ctx,
            tenant_state,
            "tenant",
            FlagMatchReason::TenantOverride {
                tenant: tenant_lower,
                state: tenant_state,
            },
        );
    }

    // 6. Global default.
    eval_state_at_layer(
        key,
        ctx,
        def.targeting.default_state,
        "global",
        FlagMatchReason::GlobalDefault {
            state: def.targeting.default_state,
        },
    )
}

/// Parses `PORTICO_FEATURE_FLAGS` env syntax (`"key1=on,key2=off,key3=50%"`).
/// Malformed entries are ignored rather than panicking so ops env typos cannot crash boot.
#[must_use]
pub fn parse_env_flag_overrides(raw: &str) -> BTreeMap<FlagKey, FlagState> {
    raw.split(',')
        .filter_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            let key = FlagKey::parse(k).ok()?;
            let state = FlagState::parse(v).ok()?;
            Some((key, state))
        })
        .collect()
}

/// In-memory collection of governed [`FeatureFlagDef`] definitions plus optional env overrides.
#[derive(Debug, Clone, Default)]
pub struct FeatureFlagRegistry {
    flags: BTreeMap<FlagKey, FeatureFlagDef>,
    env_overrides: BTreeMap<FlagKey, FlagState>,
}

impl FeatureFlagRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_env_overrides(&mut self, overrides: BTreeMap<FlagKey, FlagState>) {
        self.env_overrides = overrides;
    }

    #[must_use]
    pub fn env_overrides(&self) -> &BTreeMap<FlagKey, FlagState> {
        &self.env_overrides
    }

    pub fn upsert(&mut self, def: FeatureFlagDef) {
        self.flags.insert(def.key.clone(), def);
    }

    #[must_use]
    pub fn get(&self, key: &FlagKey) -> Option<&FeatureFlagDef> {
        self.flags.get(key)
    }

    pub fn get_mut(&mut self, key: &FlagKey) -> Option<&mut FeatureFlagDef> {
        self.flags.get_mut(key)
    }

    #[must_use]
    pub fn list(&self) -> Vec<&FeatureFlagDef> {
        self.flags.values().collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.flags.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flags.is_empty()
    }

    /// Evaluates a single flag key, failing closed (`false`) if the key is unknown.
    #[must_use]
    pub fn evaluate(&self, key: &str, ctx: &FlagEvalContext<'_>) -> FlagEvaluation {
        let Ok(parsed) = FlagKey::parse(key) else {
            return FlagEvaluation {
                key: key.to_owned(),
                enabled: false,
                reason: FlagMatchReason::UnknownFlagFailClosed,
            };
        };
        let Some(def) = self.flags.get(&parsed) else {
            return FlagEvaluation {
                key: parsed.into_string(),
                enabled: false,
                reason: FlagMatchReason::UnknownFlagFailClosed,
            };
        };
        let env_ov = self.env_overrides.get(&parsed).copied();
        evaluate_flag(def, ctx, env_ov)
    }

    /// Returns `true` when the flag is registered and evaluates to enabled for `ctx`.
    /// If `key` is NOT registered in the registry, returns `default_if_unregistered`
    /// (allowing optional domain flags to opt in cleanly without breaking unseeded tests).
    #[must_use]
    pub fn is_enabled_or(&self, key: &str, ctx: &FlagEvalContext<'_>, default_if_unregistered: bool) -> bool {
        let Ok(parsed) = FlagKey::parse(key) else {
            return default_if_unregistered;
        };
        let Some(def) = self.flags.get(&parsed) else {
            return default_if_unregistered;
        };
        let env_ov = self.env_overrides.get(&parsed).copied();
        evaluate_flag(def, ctx, env_ov).enabled
    }

    /// Evaluates all registered flags for `ctx` into a deterministic `key -> bool` map.
    #[must_use]
    pub fn evaluate_all(&self, ctx: &FlagEvalContext<'_>) -> BTreeMap<String, bool> {
        self.flags
            .iter()
            .map(|(k, def)| {
                let env_ov = self.env_overrides.get(k).copied();
                (k.as_str().to_owned(), evaluate_flag(def, ctx, env_ov).enabled)
            })
            .collect()
    }

    /// Serializes all flag definitions into a JSON string (`{"flags":[...]}`).
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let arr = self.flags.values().map(FeatureFlagDef::to_json_value).collect();
        let mut root = BTreeMap::new();
        root.insert("flags".to_owned(), JsonValue::Array(arr));
        JsonValue::Object(root).to_compact_string()
    }

    /// Loads flag definitions from a JSON string (`{"flags":[...]}` or bare `[...]`).
    pub fn load_json_str(&mut self, raw: &str) -> Result<usize, FeatureFlagError> {
        let doc = JsonValue::parse(raw)?;
        let items = match &doc {
            JsonValue::Array(arr) => arr.as_slice(),
            JsonValue::Object(obj) => obj
                .get("flags")
                .and_then(JsonValue::as_array)
                .unwrap_or(&[]),
            _ => {
                return Err(FeatureFlagError::Json(
                    "expected JSON array or {\"flags\":[...]}".to_owned(),
                ));
            }
        };
        let mut count = 0;
        for item in items {
            let def = FeatureFlagDef::from_json_value(item)?;
            self.upsert(def);
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(s: &str) -> RoleName {
        RoleName::parse(s).expect("valid role")
    }

    #[test]
    fn flag_key_and_rollout_percentage_enforce_invariants() {
        assert_eq!(
            FlagKey::parse("  Slice.Semantic_Layer ").expect("valid").as_str(),
            "slice.semantic_layer"
        );
        assert_eq!(FlagKey::parse(""), Err(FeatureFlagError::EmptyKey));
        assert!(matches!(
            FlagKey::parse("9leading_digit"),
            Err(FeatureFlagError::InvalidKey(_))
        ));
        assert!(matches!(
            FlagKey::parse("bad..dots"),
            Err(FeatureFlagError::InvalidKey(_))
        ));
        assert!(RolloutPercentage::new(100).is_ok());
        assert_eq!(
            RolloutPercentage::new(101),
            Err(FeatureFlagError::InvalidPercentage(101))
        );
        assert_eq!(FlagState::parse("50%").unwrap().to_wire_string(), "rollout:50");
        assert_eq!(FlagState::parse("on").unwrap(), FlagState::Enabled);
        assert_eq!(FlagState::parse("off").unwrap(), FlagState::Disabled);
    }

    #[test]
    fn layered_precedence_and_fail_closed_rules_are_deterministic() {
        let key = FlagKey::parse("ui.copilot_drawer").unwrap();
        let mut def = FeatureFlagDef::new(
            key,
            "Copilot Drawer",
            "AI Copilot side drawer",
            FlagScope::UiSurface,
            FlagState::Disabled,
        );
        def.targeting
            .tenant_overrides
            .insert("meridian".to_owned(), FlagState::Enabled);
        def.targeting
            .role_overrides
            .insert("data_governor".to_owned(), FlagState::Enabled);
        def.targeting
            .role_overrides
            .insert("data_consumer".to_owned(), FlagState::Disabled);
        def.targeting
            .principal_overrides
            .insert("alice".to_owned(), true);

        let roles_consumer = [role("data_consumer")];
        let roles_both = [role("data_governor"), role("data_consumer")];
        let roles_owner = [role("data_owner")];

        // Global default OFF for production + data_owner.
        let ctx_prod = FlagEvalContext {
            tenant_id: "production",
            principal_slug: "dana",
            actor_id: "dana",
            effective_roles: &roles_owner,
        };
        let eval_default = evaluate_flag(&def, &ctx_prod, None);
        assert!(!eval_default.enabled);
        assert!(matches!(eval_default.reason, FlagMatchReason::GlobalDefault { .. }));

        // Tenant override ON for meridian + data_owner.
        let ctx_meridian = FlagEvalContext {
            tenant_id: "meridian",
            ..ctx_prod
        };
        let eval_tenant = evaluate_flag(&def, &ctx_meridian, None);
        assert!(eval_tenant.enabled);
        assert!(matches!(eval_tenant.reason, FlagMatchReason::TenantOverride { .. }));

        // Role override: explicit Disabled fails closed even if another role is Enabled.
        let ctx_conflict = FlagEvalContext {
            tenant_id: "meridian",
            principal_slug: "bob",
            actor_id: "bob",
            effective_roles: &roles_both,
        };
        let eval_role_deny = evaluate_flag(&def, &ctx_conflict, None);
        assert!(!eval_role_deny.enabled);
        assert!(matches!(eval_role_deny.reason, FlagMatchReason::RoleOverride { .. }));

        // Principal override wins over role deny.
        let ctx_alice = FlagEvalContext {
            tenant_id: "production",
            principal_slug: "alice",
            actor_id: "alice",
            effective_roles: &roles_consumer,
        };
        let eval_principal = evaluate_flag(&def, &ctx_alice, None);
        assert!(eval_principal.enabled);
        assert!(matches!(
            eval_principal.reason,
            FlagMatchReason::PrincipalOverride { .. }
        ));

        // Env override wins over principal override.
        let eval_env = evaluate_flag(&def, &ctx_alice, Some(FlagState::Disabled));
        assert!(!eval_env.enabled);
        assert!(matches!(eval_env.reason, FlagMatchReason::EnvOverride { .. }));

        // Kill switch wins over everything including env override.
        def.targeting.kill_switch = true;
        let eval_kill = evaluate_flag(&def, &ctx_alice, Some(FlagState::Enabled));
        assert!(!eval_kill.enabled);
        assert_eq!(eval_kill.reason, FlagMatchReason::KillSwitch);
    }

    #[test]
    fn deterministic_rollout_and_json_round_trip() {
        let mut reg = FeatureFlagRegistry::new();
        let mut def = FeatureFlagDef::new(
            FlagKey::parse("ui.semantic.cube_store").unwrap(),
            "Cube Store Tab",
            "Pre-aggregation management tab",
            FlagScope::UiSurface,
            FlagState::Rollout(RolloutPercentage::new(50).unwrap()),
        );
        def.targeting
            .tenant_overrides
            .insert("sandbox".to_owned(), FlagState::Enabled);
        reg.upsert(def);

        let json = reg.to_json_string();
        let mut rehydrated = FeatureFlagRegistry::new();
        let loaded = rehydrated.load_json_str(&json).expect("round-trip JSON");
        assert_eq!(loaded, 1);

        let b1 = deterministic_rollout_bucket("ui.semantic.cube_store", "production", "alice");
        let b2 = deterministic_rollout_bucket("ui.semantic.cube_store", "production", "alice");
        assert_eq!(b1, b2);
        assert!(b1 < 100);

        let env = parse_env_flag_overrides("ui.semantic.cube_store=on,bad..key=on,slice.markets=25%");
        assert_eq!(env.len(), 2);
        assert_eq!(
            env.get(&FlagKey::parse("slice.markets").unwrap()),
            Some(&FlagState::Rollout(RolloutPercentage::new(25).unwrap()))
        );
    }
}
