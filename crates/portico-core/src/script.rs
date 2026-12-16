//! Domain-neutral Roc script governance types and `PostgreSQL` DDL (`portico-core`).
//!
//! Zero external crate dependencies — parse-don't-validate ADTs shared between
//! `portico-core`, `portico-kernel`, `portico-script`, `portico-web`, and downstream portals.

use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

/// Maximum length of a validated [`ScriptId`].
pub const MAX_SCRIPT_ID_LEN: usize = 96;

/// `PostgreSQL` DDL for storing governed Roc scripts and immutable content-addressed versions.
pub const SCRIPT_REGISTRY_DDL: &str = r"
CREATE TABLE IF NOT EXISTS portico_scripts (
    tenant_id TEXT NOT NULL,
    script_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    tier TEXT NOT NULL,
    engine TEXT NOT NULL,
    allowed_capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, script_id, version)
);
CREATE INDEX IF NOT EXISTS idx_portico_scripts_active
    ON portico_scripts (tenant_id, script_id, status);
";

/// Validation error for [`ScriptId`] and script lifecycle transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptSpecError {
    InvalidScriptId(String),
    EmptySource,
    InvalidEngine(String),
    InvalidStatus(String),
    InvalidTransition { from: ScriptStatus, to: ScriptStatus },
}

impl fmt::Display for ScriptSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScriptId(raw) => write!(
                f,
                "invalid script_id `{raw}` (must be 1..={MAX_SCRIPT_ID_LEN} lowercase ASCII `[a-z0-9._-]`, starting with a-z)"
            ),
            Self::EmptySource => f.write_str("script source must not be empty"),
            Self::InvalidEngine(raw) => write!(f, "invalid script engine `{raw}`"),
            Self::InvalidStatus(raw) => write!(f, "invalid script status `{raw}`"),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid script lifecycle transition {from:?} -> {to:?}")
            }
        }
    }
}

impl std::error::Error for ScriptSpecError {}

/// Parse-don't-validate identifier for a governed script (e.g. `risk.var_breach_guard`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptId(String);

impl ScriptId {
    /// Parses and validates a script identifier.
    pub fn parse(raw: impl Into<String>) -> Result<Self, ScriptSpecError> {
        let s = raw.into();
        let valid_len = !s.is_empty() && s.len() <= MAX_SCRIPT_ID_LEN;
        let valid_start = s.bytes().next().is_some_and(|b| b.is_ascii_lowercase());
        let valid_chars = s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
        if valid_len && valid_start && valid_chars {
            Ok(Self(s))
        } else {
            Err(ScriptSpecError::InvalidScriptId(s))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScriptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ScriptId {
    type Err = ScriptSpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Strictly positive script revision number (`>= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptVersion(NonZeroU32);

impl ScriptVersion {
    pub const ONE: Self = Self(NonZeroU32::MIN);

    pub fn new(raw: u32) -> Option<Self> {
        NonZeroU32::new(raw).map(Self)
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for ScriptVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Lifecycle state of a governed portal script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptStatus {
    Draft,
    Active,
    Deprecated,
}

impl ScriptStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Deprecated => "deprecated",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Active | Self::Deprecated)
                | (Self::Active, Self::Deprecated)
                | (Self::Deprecated, Self::Active)
        )
    }
}

impl FromStr for ScriptStatus {
    type Err = ScriptSpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "draft" => Ok(Self::Draft),
            "active" => Ok(Self::Active),
            "deprecated" => Ok(Self::Deprecated),
            other => Err(ScriptSpecError::InvalidStatus(other.to_owned())),
        }
    }
}

/// Selected execution backend for a governed script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ScriptEngineChoice {
    /// Instant in-process `roc-forge-eval` interpreter (`< 5 ms`, rich `ScriptValue` support).
    #[default]
    Eval,
    /// In-process `wasm-encoder` direct bump-arena WASM (`< 5 ms` compile, vectorized batch UDFs).
    DirectWasm,
    /// Full-feature `emit_rust` → `wasm32-wasip2` Component Model binary (LLVM `-O3`).
    ComponentWasm,
}

impl ScriptEngineChoice {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eval => "eval",
            Self::DirectWasm => "direct_wasm",
            Self::ComponentWasm => "component_wasm",
        }
    }
}

impl FromStr for ScriptEngineChoice {
    type Err = ScriptSpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "eval" => Ok(Self::Eval),
            "direct_wasm" | "direct" | "wasm" => Ok(Self::DirectWasm),
            "component_wasm" | "wasip2" | "component" => Ok(Self::ComponentWasm),
            other => Err(ScriptSpecError::InvalidEngine(other.to_owned())),
        }
    }
}

/// Governance classification tier for a registered script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ScriptTierKind {
    #[default]
    Pure,
    PortalHosted,
    DataUdf,
}

impl ScriptTierKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pure => "pure",
            Self::PortalHosted => "portal_hosted",
            Self::DataUdf => "data_udf",
        }
    }
}

/// Immutable, content-addressed metadata & source record for a governed Roc script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptSpec {
    pub tenant_id: String,
    pub id: ScriptId,
    pub version: ScriptVersion,
    pub name: String,
    pub description: String,
    pub source: String,
    pub sha256: String,
    pub tier: ScriptTierKind,
    pub engine: ScriptEngineChoice,
    pub allowed_capabilities: Vec<String>,
    pub status: ScriptStatus,
    pub created_by: String,
}

impl ScriptSpec {
    /// Transitions this script's lifecycle status, rejecting illegal transitions.
    pub fn transition(&mut self, next: ScriptStatus) -> Result<(), ScriptSpecError> {
        if !self.status.can_transition_to(next) {
            return Err(ScriptSpecError::InvalidTransition {
                from: self.status,
                to: next,
            });
        }
        self.status = next;
        Ok(())
    }
}
