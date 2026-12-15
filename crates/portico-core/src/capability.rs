//! Wlaschin Capability-Based Security, compile-time Typestate `AuthPipeline`,
//! instant OBO `RevocationStore`, HMAC-SHA256 `SignedWireToken`, and HATEOAS
//! multi-widget capability minting (`DatasetWidgetCaps`).

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::marker::PhantomData;
use std::sync::{Arc, RwLock};

use crate::cedar::{CedarEvaluator, EffectiveAuthz, RlsPredicate};
use crate::security::{AuditDecision, AuditLedger, Principal};
use crate::types::{ActionName, ColumnName, DatasetId, DelegationId, RoleName};

/// Domain error returned by capability minting, verification, or execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapError {
    /// Action was denied by Cedar policy or OBO scope intersection.
    Denied {
        /// Machine-readable error code (e.g. `ERR_ACTION_FORBIDDEN`).
        code: String,
        /// Human-readable denial reason.
        reason: String,
    },
    /// OBO delegation was explicitly revoked.
    DelegationRevoked {
        /// Revoked delegation identifier.
        delegation_id: DelegationId,
    },
    /// Global policy epoch advanced after the grant/token was issued.
    EpochRevoked {
        /// Policy epoch when the capability was minted.
        issued_epoch: u64,
        /// Current active policy epoch.
        current_epoch: u64,
    },
    /// Wire token HMAC-SHA256 signature verification failed.
    InvalidSignature,
    /// Wire token is past its `exp_unix` timestamp.
    TokenExpired {
        /// Token expiration Unix timestamp.
        exp_unix: u64,
        /// Verification Unix timestamp.
        now_unix: u64,
    },
    /// Wire token was replayed against a disallowed Arrow query mode (e.g. `Paged` on `Aggregate`).
    ModeForbidden {
        /// Requested Arrow query mode.
        mode: ArrowQueryMode,
    },
    /// Wire token was used to request a column dropped by Cedar CLS.
    ColumnForbidden {
        /// Disallowed column name.
        column: ColumnName,
    },
    /// Execution closure returned an application/domain error.
    ExecutionFailed(String),
}

impl CapError {
    /// Returns a stable wire error code suitable for HTTP/WebSocket/HATEOAS responses.
    pub fn code(&self) -> &str {
        match self {
            Self::Denied { code, .. } => code.as_str(),
            Self::DelegationRevoked { .. } => "ERR_DELEGATION_REVOKED",
            Self::EpochRevoked { .. } => "ERR_EPOCH_REVOKED",
            Self::InvalidSignature => "ERR_INVALID_SIGNATURE",
            Self::TokenExpired { .. } => "ERR_TOKEN_EXPIRED",
            Self::ModeForbidden { .. } => "ERR_MODE_FORBIDDEN",
            Self::ColumnForbidden { .. } => "ERR_COLUMN_FORBIDDEN",
            Self::ExecutionFailed(_) => "ERR_EXECUTION_FAILED",
        }
    }
}

impl fmt::Display for CapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied { code, reason } => write!(f, "{code}: {reason}"),
            Self::DelegationRevoked { delegation_id } => {
                write!(f, "OBO delegation '{delegation_id}' has been revoked")
            }
            Self::EpochRevoked {
                issued_epoch,
                current_epoch,
            } => write!(
                f,
                "capability epoch {issued_epoch} superseded by active epoch {current_epoch}"
            ),
            Self::InvalidSignature => f.write_str("wire token signature verification failed"),
            Self::TokenExpired { exp_unix, now_unix } => {
                write!(f, "wire token expired at {exp_unix} (now: {now_unix})")
            }
            Self::ModeForbidden { mode } => {
                write!(f, "wire token does not permit Arrow query mode '{mode}'")
            }
            Self::ColumnForbidden { column } => {
                write!(f, "column '{column}' is forbidden by Cedar CLS projection")
            }
            Self::ExecutionFailed(msg) => write!(f, "capability execution failed: {msg}"),
        }
    }
}

impl std::error::Error for CapError {}

#[derive(Debug, Clone)]
struct RevocationState {
    policy_epoch: u64,
    revoked_delegations: BTreeSet<DelegationId>,
}

/// Thread-safe revocation store modeling Valkey's sub-millisecond OBO delegation
/// revocation set and monotonic Cedar policy epoch.
#[derive(Debug, Clone)]
pub struct RevocationStore {
    inner: Arc<RwLock<RevocationState>>,
}

impl Default for RevocationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationStore {
    /// Creates a new revocation store initialized at policy epoch `1`.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(RevocationState {
                policy_epoch: 1,
                revoked_delegations: BTreeSet::new(),
            })),
        }
    }

    /// Returns the active Cedar policy revision epoch.
    pub fn current_epoch(&self) -> u64 {
        self.inner
            .read()
            .expect("RevocationStore RwLock poisoned")
            .policy_epoch
    }

    /// Atomically increments the policy epoch, instantly invalidating all previously
    /// issued capabilities and wire tokens.
    pub fn bump_epoch(&self) -> u64 {
        let mut guard = self
            .inner
            .write()
            .expect("RevocationStore RwLock poisoned");
        guard.policy_epoch += 1;
        guard.policy_epoch
    }

    /// Instantly revokes an On-Behalf-Of (OBO) delegation identifier.
    pub fn revoke_delegation(&self, delegation_id: DelegationId) {
        let mut guard = self
            .inner
            .write()
            .expect("RevocationStore RwLock poisoned");
        guard.revoked_delegations.insert(delegation_id);
    }

    /// Returns true if the given delegation identifier has been revoked.
    pub fn is_delegation_revoked(&self, delegation_id: &DelegationId) -> bool {
        self.inner
            .read()
            .expect("RevocationStore RwLock poisoned")
            .revoked_delegations
            .contains(delegation_id)
    }

    /// Verifies that neither the policy epoch nor the optional delegation has been revoked.
    pub fn check(
        &self,
        issued_epoch: u64,
        delegation_id: Option<&DelegationId>,
    ) -> Result<(), CapError> {
        let guard = self
            .inner
            .read()
            .expect("RevocationStore RwLock poisoned");
        if let Some(del_id) = delegation_id
            && guard.revoked_delegations.contains(del_id)
        {
            return Err(CapError::DelegationRevoked {
                delegation_id: del_id.clone(),
            });
        }
        if issued_epoch < guard.policy_epoch {
            return Err(CapError::EpochRevoked {
                issued_epoch,
                current_epoch: guard.policy_epoch,
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Compile-time Typestate AuthPipeline (Unverified -> Authenticated -> Authorized)
// ---------------------------------------------------------------------------

mod sealed {
    pub trait PipelineState {
        type Data;
    }
}

/// Typestate marker: pipeline has not yet bound an authenticated principal.
#[derive(Debug, Clone, Copy)]
pub struct Unverified;

/// Typestate marker: principal and role claims are authenticated, pending Cedar evaluation.
#[derive(Debug, Clone, Copy)]
pub struct Authenticated;

/// Typestate marker: Cedar authorization succeeded and an `AuthorizedGrant` was minted.
#[derive(Debug, Clone, Copy)]
pub struct Authorized;

/// Authenticated identity and role claims carried by `AuthPipeline<Authenticated>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedContext {
    /// Verified first-order actor principal.
    pub principal: Principal,
    /// Assigned Cedar roles for the human subject.
    pub subject_roles: Vec<RoleName>,
    /// Assigned Cedar roles for the acting agent (if any).
    pub agent_roles: Vec<RoleName>,
}

/// Verified, boundary-minted authorization grant passed to `ActionCapability::execute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedGrant {
    /// Authenticated principal.
    pub principal: Principal,
    /// Effective Cedar decision, RLS predicates, and CLS projection.
    pub authz: EffectiveAuthz,
    /// Policy epoch active when this grant was bound to a capability.
    pub issued_epoch: u64,
}

impl sealed::PipelineState for Unverified {
    type Data = ();
}

impl sealed::PipelineState for Authenticated {
    type Data = AuthenticatedContext;
}

impl sealed::PipelineState for Authorized {
    type Data = AuthorizedGrant;
}

/// Compile-time typestate security pipeline enforcing
/// `Unverified -> Authenticated -> Authorized -> ActionCapability<T>`.
pub struct AuthPipeline<S: sealed::PipelineState> {
    data: S::Data,
    _state: PhantomData<S>,
}

impl Default for AuthPipeline<Unverified> {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthPipeline<Unverified> {
    /// Starts a new unverified security pipeline.
    pub fn new() -> Self {
        Self {
            data: (),
            _state: PhantomData,
        }
    }

    /// Transitions from `Unverified` to `Authenticated` by binding verified identity claims.
    pub fn authenticate(
        self,
        principal: Principal,
        subject_roles: Vec<RoleName>,
        agent_roles: Vec<RoleName>,
    ) -> AuthPipeline<Authenticated> {
        AuthPipeline {
            data: AuthenticatedContext {
                principal,
                subject_roles,
                agent_roles,
            },
            _state: PhantomData,
        }
    }
}

impl AuthPipeline<Authenticated> {
    /// Returns the authenticated principal.
    pub fn principal(&self) -> &Principal {
        &self.data.principal
    }

    /// Evaluates Cedar policy (including strict Subject ∩ Agent OBO intersection) and
    /// transitions to `AuthPipeline<Authorized>` on `Allow`, or returns `Err(CapError::Denied)`.
    pub fn evaluate(
        self,
        evaluator: &CedarEvaluator,
        action: &ActionName,
        dataset: &DatasetId,
        columns: &[ColumnName],
        has_human_approval: bool,
    ) -> Result<AuthPipeline<Authorized>, CapError> {
        let authz = evaluator.evaluate(
            &self.data.principal,
            &self.data.subject_roles,
            &self.data.agent_roles,
            action,
            dataset,
            columns,
            has_human_approval,
        );
        if !authz.allowed {
            return Err(CapError::Denied {
                code: "ERR_ACTION_FORBIDDEN".to_owned(),
                reason: authz.reason,
            });
        }
        Ok(AuthPipeline {
            data: AuthorizedGrant {
                principal: self.data.principal,
                authz,
                issued_epoch: 1,
            },
            _state: PhantomData,
        })
    }
}

impl AuthPipeline<Authorized> {
    /// Borrows the verified `AuthorizedGrant`.
    pub fn grant(&self) -> &AuthorizedGrant {
        &self.data
    }

    /// Consumes the pipeline and returns the `AuthorizedGrant`.
    pub fn into_grant(self) -> AuthorizedGrant {
        self.data
    }

    /// Mints an unforgeable, private-constructor `ActionCapability<T>` bound to the
    /// live `RevocationStore` epoch and `AuditLedger`.
    pub fn mint_capability<T>(
        self,
        revocations: RevocationStore,
        audit: AuditLedger,
    ) -> Result<ActionCapability<T>, CapError> {
        let epoch = revocations.current_epoch();
        if let Err(err) = revocations.check(epoch, self.data.principal.delegation_id()) {
            audit.record_for_principal(
                &self.data.principal,
                self.data.authz.action.clone(),
                self.data.authz.dataset.as_str(),
                AuditDecision::Revoked,
                self.data.authz.matched_policy_ids.clone(),
                err.to_string(),
            );
            return Err(err);
        }

        let mut grant = self.data;
        grant.issued_epoch = epoch;
        Ok(ActionCapability {
            grant,
            revocations,
            audit,
            _marker: PhantomData,
        })
    }
}

/// Unforgeable Wlaschin capability value whose constructor is private to this module.
///
/// Domain handlers accept `ActionCapability<T>` rather than raw `User`/`Role` values;
/// executing it always checks `RevocationStore` first and appends an immutable
/// `AuditRecord` to `AuditLedger`.
pub struct ActionCapability<T> {
    grant: AuthorizedGrant,
    revocations: RevocationStore,
    audit: AuditLedger,
    _marker: PhantomData<fn() -> T>,
}

impl<T> ActionCapability<T> {
    /// Borrows the underlying `AuthorizedGrant`.
    pub fn grant(&self) -> &AuthorizedGrant {
        &self.grant
    }

    /// Checks `RevocationStore` immediately before executing `f`, and automatically
    /// appends a `Revoked`, `Allow`, or `Deny` record to `AuditLedger`.
    pub fn execute(
        self,
        f: impl FnOnce(&AuthorizedGrant) -> Result<T, CapError>,
    ) -> Result<T, CapError> {
        if let Err(err) = self
            .revocations
            .check(self.grant.issued_epoch, self.grant.principal.delegation_id())
        {
            self.audit.record_for_principal(
                &self.grant.principal,
                self.grant.authz.action.clone(),
                self.grant.authz.dataset.as_str(),
                AuditDecision::Revoked,
                self.grant.authz.matched_policy_ids.clone(),
                err.to_string(),
            );
            return Err(err);
        }

        match f(&self.grant) {
            Ok(val) => {
                self.audit.record_for_principal(
                    &self.grant.principal,
                    self.grant.authz.action.clone(),
                    self.grant.authz.dataset.as_str(),
                    AuditDecision::Allow,
                    self.grant.authz.matched_policy_ids.clone(),
                    self.grant.authz.reason.clone(),
                );
                Ok(val)
            }
            Err(err) => {
                let decision = match err {
                    CapError::DelegationRevoked { .. } | CapError::EpochRevoked { .. } => {
                        AuditDecision::Revoked
                    }
                    _ => AuditDecision::Deny,
                };
                self.audit.record_for_principal(
                    &self.grant.principal,
                    self.grant.authz.action.clone(),
                    self.grant.authz.dataset.as_str(),
                    decision,
                    self.grant.authz.matched_policy_ids.clone(),
                    err.to_string(),
                );
                Err(err)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Data-Plane Arrow Flight Wire Tokens & Multi-Widget HATEOAS Capabilities
// ---------------------------------------------------------------------------

/// Server-pushdown Arrow Flight query execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArrowQueryMode {
    /// Paginated row table view (`Action::QueryPaged`).
    Paged,
    /// Server-side grouped aggregation / chart view (`Action::QueryAggregate`).
    Aggregate,
    /// Summary KPI / detail slice (`Action::QuerySummary`).
    Summary,
    /// Live streaming CDC feed (`Action::QueryStream`).
    Stream,
}

impl ArrowQueryMode {
    /// Parses a wire query parameter name (`"paged"`, `"aggregate"`, `"summary"`, `"stream"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "paged" => Some(Self::Paged),
            "aggregate" => Some(Self::Aggregate),
            "summary" => Some(Self::Summary),
            "stream" => Some(Self::Stream),
            _ => None,
        }
    }

    /// Returns the wire query parameter name for this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paged => "paged",
            Self::Aggregate => "aggregate",
            Self::Summary => "summary",
            Self::Stream => "stream",
        }
    }

    /// Returns the Cedar action governing this Arrow query mode.
    pub fn required_action(self) -> ActionName {
        let name = match self {
            Self::Paged => "Action::QueryPaged",
            Self::Aggregate => "Action::QueryAggregate",
            Self::Summary => "Action::QuerySummary",
            Self::Stream => "Action::QueryStream",
        };
        ActionName::parse(name).expect("built-in ArrowQueryMode action name is valid")
    }
}

impl fmt::Display for ArrowQueryMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic HMAC-SHA256 signed wire ticket binding principal, dataset,
/// allowed Arrow query modes, CLS columns, RLS predicates, epoch, and expiration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWireToken {
    /// Immediate actor id (user or agent).
    pub actor: String,
    /// Delegating human subject id, if applicable.
    pub subject: Option<String>,
    /// OBO delegation id, if applicable.
    pub delegation_id: Option<DelegationId>,
    /// Target dataset identifier.
    pub dataset: DatasetId,
    /// Narrow set of Arrow query modes permitted by this ticket.
    pub allowed_modes: Vec<ArrowQueryMode>,
    /// Allowed CLS columns permitted to cross the wire.
    pub cls_columns: Vec<ColumnName>,
    /// Pushed-down RLS predicates bound into the ticket signature.
    pub rls_predicates: Vec<RlsPredicate>,
    /// Policy epoch when minted.
    pub epoch: u64,
    /// Expiration Unix timestamp (seconds).
    pub exp_unix: u64,
    /// Lowercase hex-encoded HMAC-SHA256 signature over the canonical payload.
    pub signature: String,
}

impl SignedWireToken {
    /// Mints and signs a new `SignedWireToken` using deterministic HMAC-SHA256.
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        secret: &[u8],
        actor: impl Into<String>,
        subject: Option<String>,
        delegation_id: Option<DelegationId>,
        dataset: DatasetId,
        allowed_modes: Vec<ArrowQueryMode>,
        cls_columns: Vec<ColumnName>,
        rls_predicates: Vec<RlsPredicate>,
        epoch: u64,
        exp_unix: u64,
    ) -> Self {
        let mut token = Self {
            actor: actor.into(),
            subject,
            delegation_id,
            dataset,
            allowed_modes,
            cls_columns,
            rls_predicates,
            epoch,
            exp_unix,
            signature: String::new(),
        };
        token.signature = token.compute_signature(secret);
        token
    }

    fn canonical_payload(&self) -> String {
        let modes: Vec<&str> = self
            .allowed_modes
            .iter()
            .map(|m| m.as_str())
            .collect();
        let cols: Vec<&str> = self.cls_columns.iter().map(ColumnName::as_str).collect();
        let rls: Vec<String> = self
            .rls_predicates
            .iter()
            .map(|p| match p {
                RlsPredicate::Eq { field, value } => format!("{field}={value}"),
                RlsPredicate::InList { field, values } => {
                    format!("{field} IN [{}]", values.join(","))
                }
            })
            .collect();
        format!(
            "v1|actor={}|subject={}|delegation={}|dataset={}|modes={}|cls={}|rls={}|epoch={}|exp={}",
            self.actor,
            self.subject.as_deref().unwrap_or(""),
            self.delegation_id
                .as_ref()
                .map_or("", DelegationId::as_str),
            self.dataset.as_str(),
            modes.join(","),
            cols.join(","),
            rls.join(";"),
            self.epoch,
            self.exp_unix
        )
    }

    fn compute_signature(&self, secret: &[u8]) -> String {
        let payload = self.canonical_payload();
        let digest = hmac_sha256(secret, payload.as_bytes());
        hex_encode(&digest)
    }

    /// Verifies the HMAC-SHA256 signature in constant time.
    pub fn verify_signature(&self, secret: &[u8]) -> bool {
        let expected = self.compute_signature(secret);
        constant_time_eq(self.signature.as_bytes(), expected.as_bytes())
    }

    /// Verifies signature, expiry, live revocation, requested Arrow query mode,
    /// and optional requested column against the CLS projection.
    pub fn verify_for_mode_and_column(
        &self,
        secret: &[u8],
        mode: ArrowQueryMode,
        column: Option<&ColumnName>,
        revocations: &RevocationStore,
        now_unix: u64,
    ) -> Result<(), CapError> {
        if !self.verify_signature(secret) {
            return Err(CapError::InvalidSignature);
        }
        if now_unix > self.exp_unix {
            return Err(CapError::TokenExpired {
                exp_unix: self.exp_unix,
                now_unix,
            });
        }
        revocations.check(self.epoch, self.delegation_id.as_ref())?;
        if !self.allowed_modes.contains(&mode) {
            return Err(CapError::ModeForbidden { mode });
        }
        if let Some(col) = column
            && !self.cls_columns.contains(col)
        {
            return Err(CapError::ColumnForbidden {
                column: col.clone(),
            });
        }
        Ok(())
    }

    /// Returns a compact wire representation (`<canonical_payload>.<signature>`).
    pub fn to_compact_string(&self) -> String {
        format!("{}.{}", self.canonical_payload(), self.signature)
    }

    /// Parses a compact wire representation (`<canonical_payload>.<signature>`) produced
    /// by `to_compact_string()`. Always call `verify_for_mode_and_column()` or
    /// `verify_signature()` on the returned token before trusting its claims.
    pub fn from_compact_string(compact: &str) -> Result<Self, CapError> {
        let Some((payload, sig)) = compact.rsplit_once('.') else {
            return Err(CapError::InvalidSignature);
        };
        if sig.is_empty() || !sig.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CapError::InvalidSignature);
        }

        let mut parts = payload.split('|');
        if parts.next() != Some("v1") {
            return Err(CapError::InvalidSignature);
        }

        let mut actor: Option<String> = None;
        let mut subject: Option<String> = None;
        let mut delegation_id: Option<DelegationId> = None;
        let mut dataset: Option<DatasetId> = None;
        let mut allowed_modes: Vec<ArrowQueryMode> = Vec::new();
        let mut cls_columns: Vec<ColumnName> = Vec::new();
        let mut rls_predicates: Vec<RlsPredicate> = Vec::new();
        let mut epoch: Option<u64> = None;
        let mut exp_unix: Option<u64> = None;

        for field in parts {
            let Some((key, val)) = field.split_once('=') else {
                return Err(CapError::InvalidSignature);
            };
            match key {
                "actor" => actor = Some(val.to_owned()),
                "subject" => {
                    subject = (!val.is_empty()).then(|| val.to_owned());
                }
                "delegation" => {
                    delegation_id = if val.is_empty() {
                        None
                    } else {
                        Some(DelegationId::parse(val).map_err(|_| CapError::InvalidSignature)?)
                    };
                }
                "dataset" => {
                    dataset = Some(DatasetId::parse(val).map_err(|_| CapError::InvalidSignature)?);
                }
                "modes" => {
                    allowed_modes = if val.is_empty() {
                        Vec::new()
                    } else {
                        val.split(',')
                            .map(|m| ArrowQueryMode::parse(m).ok_or(CapError::InvalidSignature))
                            .collect::<Result<Vec<_>, _>>()?
                    };
                }
                "cls" => {
                    cls_columns = if val.is_empty() {
                        Vec::new()
                    } else {
                        val.split(',')
                            .map(|c| ColumnName::parse(c).map_err(|_| CapError::InvalidSignature))
                            .collect::<Result<Vec<_>, _>>()?
                    };
                }
                "rls" => {
                    rls_predicates = if val.is_empty() {
                        Vec::new()
                    } else {
                        val.split(';')
                            .map(parse_rls_predicate)
                            .collect::<Result<Vec<_>, _>>()?
                    };
                }
                "epoch" => {
                    epoch = Some(val.parse::<u64>().map_err(|_| CapError::InvalidSignature)?);
                }
                "exp" => {
                    exp_unix = Some(val.parse::<u64>().map_err(|_| CapError::InvalidSignature)?);
                }
                _ => return Err(CapError::InvalidSignature),
            }
        }

        let actor = actor.filter(|a| !a.is_empty()).ok_or(CapError::InvalidSignature)?;
        let dataset = dataset.ok_or(CapError::InvalidSignature)?;
        let epoch = epoch.ok_or(CapError::InvalidSignature)?;
        let exp_unix = exp_unix.ok_or(CapError::InvalidSignature)?;

        Ok(Self {
            actor,
            subject,
            delegation_id,
            dataset,
            allowed_modes,
            cls_columns,
            rls_predicates,
            epoch,
            exp_unix,
            signature: sig.to_owned(),
        })
    }
}

fn parse_rls_predicate(raw: &str) -> Result<RlsPredicate, CapError> {
    if let Some((field, rest)) = raw.split_once(" IN [")
        && let Some(inner) = rest.strip_suffix(']')
    {
        let values = if inner.is_empty() {
            Vec::new()
        } else {
            inner.split(',').map(str::to_owned).collect()
        };
        return Ok(RlsPredicate::InList {
            field: field.to_owned(),
            values,
        });
    }
    if let Some((field, value)) = raw.split_once('=') {
        return Ok(RlsPredicate::Eq {
            field: field.to_owned(),
            value: value.to_owned(),
        });
    }
    Err(CapError::InvalidSignature)
}

/// Unforgeable Arrow Flight stream capability bound to a single query mode and
/// Cedar CLS/RLS projection. Private constructor prevents forging outside this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArrowStreamCapability {
    mode: ArrowQueryMode,
    endpoint: String,
    token: SignedWireToken,
}

impl ArrowStreamCapability {
    fn mint_from_authz(
        secret: &[u8],
        principal: &Principal,
        authz: &EffectiveAuthz,
        mode: ArrowQueryMode,
        endpoint: String,
        epoch: u64,
        exp_unix: u64,
    ) -> Self {
        let token = SignedWireToken::mint(
            secret,
            principal.actor_id(),
            principal.subject_id().map(|u| u.as_str().to_owned()),
            principal.delegation_id().cloned(),
            authz.dataset.clone(),
            vec![mode],
            authz.cls.allowed_columns.clone(),
            authz.rls_predicates.clone(),
            epoch,
            exp_unix,
        );
        Self {
            mode,
            endpoint,
            token,
        }
    }

    /// Returns the sole Arrow query mode bound to this capability.
    pub fn mode(&self) -> ArrowQueryMode {
        self.mode
    }

    /// Returns the `/ws/flight` endpoint URI for this capability.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns the signed wire ticket for transport to `@portico/arrow-bus`.
    pub fn token(&self) -> &SignedWireToken {
        &self.token
    }

    /// Validates an incoming Flight WebSocket request against this capability,
    /// rejecting mode replay (e.g. replaying `Paged` on `Aggregate`), CLS-dropped
    /// columns, revoked delegations, expired tokens, or tampered signatures.
    pub fn verify_request(
        &self,
        secret: &[u8],
        requested_mode: ArrowQueryMode,
        requested_column: Option<&ColumnName>,
        revocations: &RevocationStore,
        now_unix: u64,
    ) -> Result<(), CapError> {
        self.token.verify_for_mode_and_column(
            secret,
            requested_mode,
            requested_column,
            revocations,
            now_unix,
        )
    }
}

/// HATEOAS capability envelope serialized to pure Roc browser widgets
/// (`Cap(a) : [Granted(a), Denied(Str)]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HateoasCap<T> {
    /// Action/widget is permitted and carries its narrow, unforgeable capability payload.
    Granted(T),
    /// Action/widget is forbidden and carries a safe machine-readable code and reason.
    Denied {
        /// Stable denial code (e.g. `ERR_ACTION_FORBIDDEN`).
        code: String,
        /// Safe user-facing / diagnostic denial message.
        reason: String,
    },
}

impl<T> HateoasCap<T> {
    /// Returns true if this capability is `Granted`.
    pub fn is_granted(&self) -> bool {
        matches!(self, Self::Granted(_))
    }

    /// Returns true if this capability is `Denied`.
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied { .. })
    }

    /// Borrows the granted payload if `Granted`.
    pub fn granted(&self) -> Option<&T> {
        match self {
            Self::Granted(inner) => Some(inner),
            Self::Denied { .. } => None,
        }
    }

    /// Transforms the granted payload while preserving any `Denied` envelope.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> HateoasCap<U> {
        match self {
            Self::Granted(inner) => HateoasCap::Granted(f(inner)),
            Self::Denied { code, reason } => HateoasCap::Denied { code, reason },
        }
    }
}

/// Multi-widget HATEOAS capability bundle for a shared dataset workspace, ensuring
/// Table, Chart, Row Detail, and Export are each independently authorized and
/// mode/CLS-bound without leaking a single byte across tiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetWidgetCaps {
    /// Paginated data grid capability (`Action::QueryPaged` -> `ArrowQueryMode::Paged`).
    pub table_paged: HateoasCap<ArrowStreamCapability>,
    /// Grouped chart aggregation capability (`Action::QueryAggregate` -> `ArrowQueryMode::Aggregate`).
    pub chart_aggregate: HateoasCap<ArrowStreamCapability>,
    /// Single-row detail inspector capability (`Action::ViewDetail` -> `ArrowQueryMode::Summary`).
    pub row_detail: HateoasCap<ArrowStreamCapability>,
    /// Signed dataset export token/URL (`Action::Export`).
    pub export: HateoasCap<String>,
}

/// Evaluates Cedar policies independently for Table, Chart, Row Detail, and Export on
/// a shared dataset, minting per-widget HATEOAS capabilities with mode- and CLS-bound
/// `SignedWireToken`s.
#[allow(clippy::too_many_arguments)]
pub fn mint_dataset_widget_caps(
    evaluator: &CedarEvaluator,
    revocations: &RevocationStore,
    signing_secret: &[u8],
    flight_endpoint: &str,
    principal: &Principal,
    subject_roles: &[RoleName],
    agent_roles: &[RoleName],
    dataset: &DatasetId,
    all_columns: &[ColumnName],
    has_human_approval: bool,
    exp_unix: u64,
) -> DatasetWidgetCaps {
    let epoch = revocations.current_epoch();
    if let Err(err) = revocations.check(epoch, principal.delegation_id()) {
        let code = err.code().to_owned();
        let reason = err.to_string();
        return DatasetWidgetCaps {
            table_paged: HateoasCap::Denied {
                code: code.clone(),
                reason: reason.clone(),
            },
            chart_aggregate: HateoasCap::Denied {
                code: code.clone(),
                reason: reason.clone(),
            },
            row_detail: HateoasCap::Denied {
                code: code.clone(),
                reason: reason.clone(),
            },
            export: HateoasCap::Denied { code, reason },
        };
    }

    let mint_stream = |action_str: &str, mode: ArrowQueryMode| -> HateoasCap<ArrowStreamCapability> {
        let action = ActionName::parse(action_str).expect("valid built-in action");
        let authz = evaluator.evaluate(
            principal,
            subject_roles,
            agent_roles,
            &action,
            dataset,
            all_columns,
            has_human_approval,
        );
        if authz.allowed {
            let endpoint = format!("{flight_endpoint}?mode={}", mode.as_str());
            HateoasCap::Granted(ArrowStreamCapability::mint_from_authz(
                signing_secret,
                principal,
                &authz,
                mode,
                endpoint,
                epoch,
                exp_unix,
            ))
        } else {
            HateoasCap::Denied {
                code: "ERR_ACTION_FORBIDDEN".to_owned(),
                reason: authz.reason,
            }
        }
    };

    let table_paged = mint_stream("Action::QueryPaged", ArrowQueryMode::Paged);
    let chart_aggregate = mint_stream("Action::QueryAggregate", ArrowQueryMode::Aggregate);
    let row_detail = mint_stream("Action::ViewDetail", ArrowQueryMode::Summary);

    let export_action = ActionName::parse("Action::Export").expect("valid built-in action");
    let export_authz = evaluator.evaluate(
        principal,
        subject_roles,
        agent_roles,
        &export_action,
        dataset,
        all_columns,
        has_human_approval,
    );
    let export = if export_authz.allowed {
        let export_token = SignedWireToken::mint(
            signing_secret,
            principal.actor_id(),
            principal.subject_id().map(|u| u.as_str().to_owned()),
            principal.delegation_id().cloned(),
            dataset.clone(),
            vec![ArrowQueryMode::Stream],
            export_authz.cls.allowed_columns,
            export_authz.rls_predicates,
            epoch,
            exp_unix,
        );
        HateoasCap::Granted(export_token.to_compact_string())
    } else {
        HateoasCap::Denied {
            code: "ERR_ACTION_FORBIDDEN".to_owned(),
            reason: export_authz.reason,
        }
    };

    DatasetWidgetCaps {
        table_paged,
        chart_aggregate,
        row_detail,
        export,
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + crate::constants::SHA256_MAX_PADDING_BYTES);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % crate::constants::SHA256_BLOCK_BYTES)
        != crate::constants::SHA256_PAD_TARGET_MOD
    {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(crate::constants::SHA256_BLOCK_BYTES) {
        let mut schedule = [0u32; crate::constants::SHA256_BLOCK_BYTES];
        for (i, word) in schedule
            .iter_mut()
            .take(crate::constants::SHA256_INITIAL_WORDS)
            .enumerate()
        {
            let offset = i * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for i in crate::constants::SHA256_INITIAL_WORDS..crate::constants::SHA256_BLOCK_BYTES {
            let s0 = schedule[i - 15].rotate_right(7)
                ^ schedule[i - 15].rotate_right(18)
                ^ (schedule[i - 15] >> 3);
            let s1 = schedule[i - 2].rotate_right(17)
                ^ schedule[i - 2].rotate_right(19)
                ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[i - 7])
                .wrapping_add(s1);
        }

        let [
            mut reg_a,
            mut reg_b,
            mut reg_c,
            mut reg_d,
            mut reg_e,
            mut reg_f,
            mut reg_g,
            mut reg_h,
        ] = state;
        for i in 0..64 {
            let s1 = reg_e.rotate_right(6) ^ reg_e.rotate_right(11) ^ reg_e.rotate_right(25);
            let ch = (reg_e & reg_f) ^ ((!reg_e) & reg_g);
            let temp1 = reg_h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(schedule[i]);
            let s0 = reg_a.rotate_right(2) ^ reg_a.rotate_right(13) ^ reg_a.rotate_right(22);
            let maj = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
            let temp2 = s0.wrapping_add(maj);

            reg_h = reg_g;
            reg_g = reg_f;
            reg_f = reg_e;
            reg_e = reg_d.wrapping_add(temp1);
            reg_d = reg_c;
            reg_c = reg_b;
            reg_b = reg_a;
            reg_a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(reg_a);
        state[1] = state[1].wrapping_add(reg_b);
        state[2] = state[2].wrapping_add(reg_c);
        state[3] = state[3].wrapping_add(reg_d);
        state[4] = state[4].wrapping_add(reg_e);
        state[5] = state[5].wrapping_add(reg_f);
        state[6] = state[6].wrapping_add(reg_g);
        state[7] = state[7].wrapping_add(reg_h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; crate::constants::SHA256_DIGEST_BYTES] {
    let mut key_block = [0u8; crate::constants::SHA256_BLOCK_BYTES];
    if key.len() > crate::constants::SHA256_BLOCK_BYTES {
        let hashed = sha256(key);
        key_block[..crate::constants::SHA256_DIGEST_BYTES].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [crate::constants::HMAC_IPAD_BYTE; crate::constants::SHA256_BLOCK_BYTES];
    let mut opad = [crate::constants::HMAC_OPAD_BYTE; crate::constants::SHA256_BLOCK_BYTES];
    for i in 0..crate::constants::SHA256_BLOCK_BYTES {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Vec::with_capacity(crate::constants::SHA256_BLOCK_BYTES + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(
        crate::constants::SHA256_BLOCK_BYTES + crate::constants::SHA256_DIGEST_BYTES,
    );
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Computes a lowercase hexadecimal HMAC-SHA256 digest using pure-Rust SHA-256.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, message))
}

/// Constant-time byte-slice comparison for cryptographic MAC verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cedar::PolicySet;
    use crate::security::RoleRegistry;
    use crate::types::{AgentId, UserId};

    const WIDGET_POLICIES: &str = r#"
        @id("owner-all-views")
        permit(
            principal in Role::"data_owner",
            action in [Action::"QueryPaged", Action::"QueryAggregate", Action::"ViewDetail", Action::"Export"],
            resource is Row
        ) when {
            resource.dataset == "caspian.trades"
        };

        @id("owner-all-cols")
        permit(
            principal in Role::"data_owner",
            action == Action::"ViewColumn",
            resource is Column
        ) when {
            resource.dataset == "caspian.trades"
        };

        @id("forbid-agent-chart")
        forbid(
            principal is Agent,
            action == Action::"QueryAggregate",
            resource is Row
        );

        @id("forbid-agent-export")
        forbid(
            principal is Agent,
            action == Action::"Export",
            resource
        ) when {
            context.is_agent == true &&
            context.has_human_approval == false
        };

        @id("forbid-agent-fee-bps")
        forbid(
            principal is Agent,
            action == Action::"ViewColumn",
            resource is Column
        ) when {
            resource.column == "fee_bps"
        };
    "#;

    fn test_columns() -> Vec<ColumnName> {
        ["trade_id", "symbol", "price", "fee_bps"]
            .into_iter()
            .map(|c| ColumnName::parse(c).unwrap())
            .collect()
    }

    #[test]
    fn typestate_pipeline_executes_and_instant_revocation_blocks_execution() {
        let evaluator = CedarEvaluator::new(
            PolicySet::parse(WIDGET_POLICIES).unwrap(),
            RoleRegistry::default_portico(),
        );
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();
        let dataset = DatasetId::parse("caspian.trades").unwrap();
        let cols = test_columns();

        let delegation = DelegationId::parse("del-live-1").unwrap();
        let obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-7").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: delegation.clone(),
            scopes: vec![ActionName::parse("QueryPaged").unwrap()],
        };

        // 1. Happy path: Unverified -> Authenticated -> Authorized -> ActionCapability -> execute
        let cap = AuthPipeline::new()
            .authenticate(
                obo.clone(),
                vec![RoleName::parse("data_owner").unwrap()],
                vec![RoleName::parse("data_owner").unwrap()],
            )
            .evaluate(
                &evaluator,
                &ActionName::parse("QueryPaged").unwrap(),
                &dataset,
                &cols,
                false,
            )
            .expect("authorized")
            .mint_capability::<usize>(revocations.clone(), audit.clone())
            .expect("capability minted");

        let allowed_col_count = cap
            .execute(|grant| Ok(grant.authz.cls.allowed_columns.len()))
            .expect("execution succeeds before revocation");
        assert_eq!(allowed_col_count, 3); // fee_bps stripped for Agent
        assert_eq!(audit.len(), 1);
        assert_eq!(audit.snapshot()[0].decision, AuditDecision::Allow);

        // 2. Mint a second capability, then revoke the delegation BEFORE execute()
        let cap_to_revoke = AuthPipeline::new()
            .authenticate(
                obo,
                vec![RoleName::parse("data_owner").unwrap()],
                vec![RoleName::parse("data_owner").unwrap()],
            )
            .evaluate(
                &evaluator,
                &ActionName::parse("QueryPaged").unwrap(),
                &dataset,
                &cols,
                false,
            )
            .expect("authorized before revocation")
            .mint_capability::<&str>(revocations.clone(), audit.clone())
            .expect("minted before revocation");

        // Instant OBO revocation!
        revocations.revoke_delegation(delegation.clone());

        let err = cap_to_revoke
            .execute(|_| Ok("should never execute"))
            .expect_err("must be blocked by instant OBO revocation");
        assert_eq!(
            err,
            CapError::DelegationRevoked {
                delegation_id: delegation,
            }
        );
        assert_eq!(audit.len(), 2);
        assert_eq!(audit.snapshot()[1].decision, AuditDecision::Revoked);
    }

    #[test]
    fn multi_widget_hateoas_table_allowed_chart_denied_detail_scoped_export_denied() {
        let evaluator = CedarEvaluator::new(
            PolicySet::parse(WIDGET_POLICIES).unwrap(),
            RoleRegistry::default_portico(),
        );
        let revocations = RevocationStore::new();
        let secret = b"portico-test-signing-key-32bytes!!!!";
        let dataset = DatasetId::parse("caspian.trades").unwrap();
        let cols = test_columns();

        let obo_agent = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-2").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: DelegationId::parse("del-widgets").unwrap(),
            scopes: vec![
                ActionName::parse("QueryPaged").unwrap(),
                ActionName::parse("QueryAggregate").unwrap(),
                ActionName::parse("ViewDetail").unwrap(),
                ActionName::parse("Export").unwrap(),
            ],
        };

        let caps = mint_dataset_widget_caps(
            &evaluator,
            &revocations,
            secret,
            "/mfe/market_data/ws/flight",
            &obo_agent,
            &[RoleName::parse("data_owner").unwrap()],
            &[RoleName::parse("data_owner").unwrap()],
            &dataset,
            &cols,
            false,
            2_000_000_000,
        );

        // Table: ALLOWED
        let table_cap = caps.table_paged.granted().expect("Table must be Granted");
        assert_eq!(table_cap.mode(), ArrowQueryMode::Paged);

        // Chart: DENIED
        assert!(caps.chart_aggregate.is_denied(), "Chart must be Denied for AI agent");

        // Row Detail: ALLOWED & SCOPED (Summary mode, fee_bps stripped)
        let detail_cap = caps.row_detail.granted().expect("Row detail must be Granted");
        assert_eq!(detail_cap.mode(), ArrowQueryMode::Summary);

        // Export: DENIED (no human approval)
        assert!(caps.export.is_denied(), "Export must be Denied without human approval");

        // Verify Table ticket works for Paged + symbol
        assert!(
            table_cap
                .verify_request(
                    secret,
                    ArrowQueryMode::Paged,
                    Some(&ColumnName::parse("symbol").unwrap()),
                    &revocations,
                    1_900_000_000,
                )
                .is_ok()
        );

        // Reject replaying Table Paged ticket on Aggregate mode!
        let replay_err = table_cap
            .verify_request(
                secret,
                ArrowQueryMode::Aggregate,
                Some(&ColumnName::parse("symbol").unwrap()),
                &revocations,
                1_900_000_000,
            )
            .expect_err("Paged ticket must be rejected on Aggregate mode");
        assert_eq!(
            replay_err,
            CapError::ModeForbidden {
                mode: ArrowQueryMode::Aggregate
            }
        );

        // Reject querying CLS-dropped column (fee_bps)!
        let cls_err = table_cap
            .verify_request(
                secret,
                ArrowQueryMode::Paged,
                Some(&ColumnName::parse("fee_bps").unwrap()),
                &revocations,
                1_900_000_000,
            )
            .expect_err("CLS-dropped column fee_bps must be rejected");
        assert_eq!(
            cls_err,
            CapError::ColumnForbidden {
                column: ColumnName::parse("fee_bps").unwrap()
            }
        );

        // Reject after epoch bump!
        revocations.bump_epoch();
        let epoch_err = table_cap
            .verify_request(
                secret,
                ArrowQueryMode::Paged,
                None,
                &revocations,
                1_900_000_000,
            )
            .expect_err("Epoch bump must invalidate previously minted wire tickets");
        assert!(matches!(epoch_err, CapError::EpochRevoked { .. }));
    }

    #[test]
    fn signed_wire_token_compact_round_trip_and_tamper_detection() {
        let secret = b"portico-roundtrip-secret";
        let revocations = RevocationStore::new();
        let token = SignedWireToken::mint(
            secret,
            "agent:sql-copilot",
            Some("alice".to_owned()),
            Some(DelegationId::parse("del-copilot-alice-01").unwrap()),
            DatasetId::parse("caspian.trades").unwrap(),
            vec![ArrowQueryMode::Paged],
            vec![
                ColumnName::parse("symbol").unwrap(),
                ColumnName::parse("notional").unwrap(),
            ],
            vec![
                RlsPredicate::Eq {
                    field: "desk".to_owned(),
                    value: "equities".to_owned(),
                },
                RlsPredicate::InList {
                    field: "venue".to_owned(),
                    values: vec!["XNAS".to_owned(), "XNYS".to_owned()],
                },
            ],
            1,
            2_000_000_000,
        );

        let wire = token.to_compact_string();
        let parsed = SignedWireToken::from_compact_string(&wire).expect("valid compact wire token");
        assert_eq!(parsed, token);
        assert!(
            parsed
                .verify_for_mode_and_column(
                    secret,
                    ArrowQueryMode::Paged,
                    Some(&ColumnName::parse("symbol").unwrap()),
                    &revocations,
                    1_900_000_000,
                )
                .is_ok()
        );

        let tampered = wire.replace("modes=paged", "modes=aggregate");
        let parsed_tampered =
            SignedWireToken::from_compact_string(&tampered).expect("structurally parseable");
        assert_eq!(
            parsed_tampered.verify_for_mode_and_column(
                secret,
                ArrowQueryMode::Aggregate,
                None,
                &revocations,
                1_900_000_000,
            ),
            Err(CapError::InvalidSignature)
        );
    }

    #[test]
    fn sha256_matches_standard_test_vector() {
        // FIPS 180-4 test vector for "abc"
        let digest = sha256(b"abc");
        assert_eq!(
            hex_encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
