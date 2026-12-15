//! Zero-dependency cryptographic BFF-to-slice trust (`X-Portico-Signature` HMAC-SHA-256)
//! and RFC 7519 `HS256` OIDC/JWT Bearer principal verification.
//!
//! - [`BffHeaderSigner`] signs outbound `X-Portico-*` identity, RLS, and write-permission
//!   headers injected by the Axum BFF proxy so downstream Rust, Python, and TypeScript
//!   vertical-slice services reject spoofed direct-to-slice requests (`401 Unauthorized`).
//! - [`JwtVerifier`] verifies `Authorization: Bearer <jwt>` (`HS256`) tokens and converts
//!   verified claims into parsed [`portico_core::Principal`] + [`portico_core::RoleName`] sets
//!   (supporting both human OIDC users and AI Agent On-Behalf-Of delegations).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use portico_core::{ActionName, AgentId, DelegationId, Principal, RoleName, UserId};

use crate::adapters::crypto::{
    base64url_decode, base64url_encode, ct_eq, hex_encode, hmac_sha256, sha256,
};
use crate::adapters::ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify};
use crate::adapters::http_client::{HttpEndpoint, send_http1};
use crate::json_util::{now_unix_secs, write_escaped_str};

/// HTTP header carrying the Unix timestamp (seconds) bound into `X-Portico-Signature`.
pub const HEADER_BFF_TIMESTAMP: &str = "X-Portico-Timestamp";
/// HTTP header carrying the versioned HMAC-SHA-256 signature (`v1=<64-lowercase-hex>`).
pub const HEADER_BFF_SIGNATURE: &str = "X-Portico-Signature";
/// Optional HTTP header carrying the multi-tenant identifier bound into `X-Portico-Signature` when present.
pub const HEADER_BFF_TENANT: &str = "X-Portico-Tenant";
/// Standard W3C Trace Context HTTP header name (`00-<trace-id>-<span-id>-<flags>`).
pub const HEADER_TRACEPARENT: &str = "traceparent";
/// Convenience response header surfacing the 32-hex W3C trace identifier.
pub const HEADER_TRACE_ID: &str = "X-Portico-Trace-Id";
/// Version prefix for canonical BFF header signatures.
pub const SIGNATURE_VERSION_PREFIX: &str = "v1=";
/// Default maximum allowed clock skew / replay window in seconds (5 minutes).
pub const DEFAULT_MAX_SKEW_SECS: u64 = 300;

/// Errors produced during BFF header signature or OIDC/JWT Bearer verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustError {
    /// Required signature or timestamp header was missing or empty.
    MissingHeader {
        /// Name of the missing header.
        header: &'static str,
    },
    /// Timestamp header was not a valid Unix epoch integer.
    InvalidTimestamp {
        /// Raw timestamp header value.
        value: String,
    },
    /// Timestamp fell outside the allowed skew/replay window.
    TimestampSkew {
        /// Timestamp presented by caller.
        presented: u64,
        /// Current server Unix timestamp.
        now: u64,
        /// Maximum permitted skew in seconds.
        max_skew_secs: u64,
    },
    /// Signature format was invalid or HMAC-SHA-256 verification failed.
    InvalidSignature {
        /// Diagnostic detail.
        reason: &'static str,
    },
    /// JWT structure, `Base64URL` encoding, header algorithm, or JSON claims were malformed.
    MalformedJwt {
        /// Diagnostic detail.
        reason: String,
    },
    /// JWT `exp` claim is in the past.
    JwtExpired {
        /// Token expiration timestamp.
        exp: u64,
        /// Current server Unix timestamp.
        now: u64,
    },
    /// JWT `iss` or `aud` did not match the verifier's configured expectation.
    JwtClaimMismatch {
        /// Claim name (`iss` or `aud`).
        claim: &'static str,
        /// Expected value.
        expected: String,
        /// Actual claim value (or `<missing>`).
        actual: String,
    },
    /// JWT identity claim failed `portico-core` domain newtype parsing.
    InvalidIdentityClaim {
        /// Claim name (`sub`, `roles`, `agent_id`, `delegation_id`, or `scopes`).
        claim: &'static str,
        /// Underlying parse error message.
        reason: String,
    },
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader { header } => write!(f, "missing required trust header '{header}'"),
            Self::InvalidTimestamp { value } => {
                write!(f, "invalid BFF timestamp header '{value}'")
            }
            Self::TimestampSkew {
                presented,
                now,
                max_skew_secs,
            } => write!(
                f,
                "BFF signature timestamp {presented} outside +/-{max_skew_secs}s window (now={now})"
            ),
            Self::InvalidSignature { reason } => write!(f, "invalid cryptographic signature: {reason}"),
            Self::MalformedJwt { reason } => write!(f, "malformed JWT: {reason}"),
            Self::JwtExpired { exp, now } => {
                write!(f, "JWT expired at unix {exp} (current unix {now})")
            }
            Self::JwtClaimMismatch {
                claim,
                expected,
                actual,
            } => write!(
                f,
                "JWT claim '{claim}' mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::InvalidIdentityClaim { claim, reason } => {
                write!(f, "invalid JWT identity claim '{claim}': {reason}")
            }
        }
    }
}

impl std::error::Error for TrustError {}

// ---------------------------------------------------------------------------
// Cryptographic BFF-to-Slice Header Signing (`X-Portico-Signature`)
// ---------------------------------------------------------------------------

/// Canonical set of request method, path, and trusted `X-Portico-*` headers covered by
/// `X-Portico-Signature`.
///
/// The exact same newline-delimited canonical string is verified by Rust, Python (`hmac`),
/// and TypeScript (`node:crypto`) vertical-slice services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BffSignedContext<'a> {
    /// Uppercase HTTP verb (`GET`, `POST`, ...).
    pub method: &'a str,
    /// Pathname without query string (e.g. `"/fragment"` or `"/orders/ALG-401/toggle"`).
    pub path: &'a str,
    /// `X-Portico-Principal` header value.
    pub principal: &'a str,
    /// `X-Portico-Display-Name` header value.
    pub display_name: &'a str,
    /// `X-Portico-Role` header value.
    pub role: &'a str,
    /// `X-Portico-Rls-Venue` header value (empty string when unfiltered).
    pub rls_venue: &'a str,
    /// `X-Portico-Can-Write` boolean flag (`"true"` / `"false"`).
    pub can_write: bool,
    /// `X-Portico-Actor` header value.
    pub actor: &'a str,
    /// `X-Portico-Subject` header value (empty string when absent).
    pub subject: &'a str,
    /// `X-Portico-Delegation` header value (empty string when absent).
    pub delegation: &'a str,
    /// Optional `X-Portico-Tenant` multi-tenant identifier. When `Some`, bound into the canonical
    /// signing payload and emitted as `X-Portico-Tenant`; when `None`, omitted for 100% backward
    /// compatibility with existing slices.
    pub tenant_id: Option<String>,
}

impl BffSignedContext<'_> {
    /// Attaches a multi-tenant identifier (`X-Portico-Tenant`) to this BFF signing context.
    #[must_use]
    pub fn with_tenant(mut self, tid: impl Into<String>) -> Self {
        self.tenant_id = Some(tid.into());
        self
    }

    /// Returns the optional `("X-Portico-Tenant", <tenant_id>)` header pair when `tenant_id` is non-empty.
    pub fn tenant_header(&self) -> Option<(&'static str, &str)> {
        self.tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|tid| (HEADER_BFF_TENANT, tid))
    }

    /// Builds the deterministic v1 canonical signing string bound to `timestamp_unix`.
    pub fn canonical_message(&self, timestamp_unix: u64) -> String {
        let method = self.method.trim().to_ascii_uppercase();
        let path_only = self.path.split('?').next().unwrap_or(self.path);
        let can_write = if self.can_write { "true" } else { "false" };
        let mut msg = format!(
            "v1\n{timestamp_unix}\n{method}\n{path_only}\n{}\n{}\n{}\n{}\n{can_write}\n{}\n{}\n{}",
            self.principal.trim(),
            self.display_name.trim(),
            self.role.trim(),
            self.rls_venue.trim(),
            self.actor.trim(),
            self.subject.trim(),
            self.delegation.trim(),
        );
        if let Some((_, tid)) = self.tenant_header() {
            msg.push('\n');
            msg.push_str(tid);
        }
        msg
    }
}

/// Zero-dependency HMAC-SHA-256 signer and verifier for BFF-to-slice trust headers.
#[derive(Clone)]
pub struct BffHeaderSigner {
    secret: Vec<u8>,
    max_skew_secs: u64,
}

impl fmt::Debug for BffHeaderSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffHeaderSigner")
            .field("secret_len", &self.secret.len())
            .field("max_skew_secs", &self.max_skew_secs)
            .finish_non_exhaustive()
    }
}

impl BffHeaderSigner {
    /// Creates a new signer with the supplied shared HMAC secret and default 300s skew window.
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: secret.into(),
            max_skew_secs: DEFAULT_MAX_SKEW_SECS,
        }
    }

    /// Overrides the maximum allowed timestamp skew window (in seconds).
    #[must_use]
    pub fn with_max_skew_secs(mut self, max_skew_secs: u64) -> Self {
        self.max_skew_secs = max_skew_secs;
        self
    }

    /// Computes the `X-Portico-Signature` value (`v1=<hex>`) at an explicit Unix timestamp.
    pub fn sign_at(&self, ctx: &BffSignedContext<'_>, timestamp_unix: u64) -> String {
        let canonical = ctx.canonical_message(timestamp_unix);
        let mac = hmac_sha256(&self.secret, canonical.as_bytes());
        format!("{SIGNATURE_VERSION_PREFIX}{}", hex_encode(&mac))
    }

    /// Produces the `[("X-Portico-Timestamp", ...), ("X-Portico-Signature", ...)]` header pair
    /// using the current Unix clock.
    pub fn sign_headers(&self, ctx: &BffSignedContext<'_>) -> [(&'static str, String); 2] {
        let now = now_unix_secs();
        let sig = self.sign_at(ctx, now);
        [(HEADER_BFF_TIMESTAMP, now.to_string()), (HEADER_BFF_SIGNATURE, sig)]
    }

    /// Produces the signed BFF trust headers (`X-Portico-Timestamp`, `X-Portico-Signature`) plus
    /// `X-Portico-Tenant` whenever `ctx.tenant_id` is `Some` and non-empty.
    pub fn sign_all_headers(&self, ctx: &BffSignedContext<'_>) -> Vec<(&'static str, String)> {
        let [ts, sig] = self.sign_headers(ctx);
        let mut headers = Vec::with_capacity(3);
        headers.push(ts);
        headers.push(sig);
        if let Some((name, tid)) = ctx.tenant_header() {
            headers.push((name, tid.to_owned()));
        }
        headers
    }

    /// Verifies `X-Portico-Timestamp` and `X-Portico-Signature` against `ctx` at an explicit `now_unix`.
    pub fn verify_at(
        &self,
        ctx: &BffSignedContext<'_>,
        timestamp_raw: &str,
        signature_raw: &str,
        now_unix: u64,
    ) -> Result<(), TrustError> {
        let ts_trimmed = timestamp_raw.trim();
        if ts_trimmed.is_empty() {
            return Err(TrustError::MissingHeader {
                header: HEADER_BFF_TIMESTAMP,
            });
        }
        let sig_trimmed = signature_raw.trim();
        if sig_trimmed.is_empty() {
            return Err(TrustError::MissingHeader {
                header: HEADER_BFF_SIGNATURE,
            });
        }

        let presented = ts_trimmed
            .parse::<u64>()
            .map_err(|_| TrustError::InvalidTimestamp {
                value: ts_trimmed.to_owned(),
            })?;
        let skew = now_unix.abs_diff(presented);
        if skew > self.max_skew_secs {
            return Err(TrustError::TimestampSkew {
                presented,
                now: now_unix,
                max_skew_secs: self.max_skew_secs,
            });
        }

        if !sig_trimmed.starts_with(SIGNATURE_VERSION_PREFIX) {
            return Err(TrustError::InvalidSignature {
                reason: "signature must start with 'v1='",
            });
        }
        let expected = self.sign_at(ctx, presented);
        if !ct_eq(expected.as_bytes(), sig_trimmed.as_bytes()) {
            return Err(TrustError::InvalidSignature {
                reason: "HMAC-SHA-256 verification failed",
            });
        }
        Ok(())
    }

    /// Verifies `X-Portico-Timestamp` and `X-Portico-Signature` against `ctx` using the current Unix clock.
    pub fn verify(
        &self,
        ctx: &BffSignedContext<'_>,
        timestamp_raw: &str,
        signature_raw: &str,
    ) -> Result<(), TrustError> {
        self.verify_at(ctx, timestamp_raw, signature_raw, now_unix_secs())
    }
}

// ---------------------------------------------------------------------------
// RFC 7519 HS256 OIDC/JWT Bearer Verification & Principal Extraction
// ---------------------------------------------------------------------------

/// Verified OIDC/JWT claims extracted from an `Authorization: Bearer <token>` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtClaims {
    /// Subject user ID (`sub`, e.g. `"alice"` or `"maya.patel"`).
    pub sub: String,
    /// Optional human-readable display name (`name`).
    pub name: Option<String>,
    /// Cedar authorization role names (`roles`, e.g. `["data_owner"]`).
    pub roles: Vec<String>,
    /// Optional acting AI/service agent ID (`agent_id` or `act`) for OBO delegations.
    pub agent_id: Option<String>,
    /// Optional revocable delegation ID (`delegation_id`) for OBO delegations.
    pub delegation_id: Option<String>,
    /// Optional OBO action scopes (`scopes`, e.g. `["Action::QueryPaged"]`).
    pub scopes: Vec<String>,
    /// Optional admin actor ID (`imp`) performing a Read-Only "View As" impersonation session.
    pub impersonator: Option<String>,
    /// When `true` (`ro: true`), all mutating actions are denied (e.g. Read-Only "View As" mode).
    pub read_only: bool,
    /// Optional multi-tenant identifier (`tid`), omitted from JSON when `None`.
    pub tenant_id: Option<String>,
    /// Optional token issuer (`iss`).
    pub iss: Option<String>,
    /// Optional token audience (`aud`).
    pub aud: Option<String>,
    /// Issued-at Unix timestamp (`iat`).
    pub iat: u64,
    /// Expiration Unix timestamp (`exp`).
    pub exp: u64,
}

impl JwtClaims {
    /// Returns `true` when this token represents an admin "View As" impersonation session.
    pub const fn is_impersonated(&self) -> bool {
        self.impersonator.is_some()
    }

    /// Marks these claims as a Read-Only "View As" impersonation session initiated by `impersonator`.
    #[must_use]
    pub fn with_read_only_impersonation(mut self, impersonator: impl Into<String>) -> Self {
        self.impersonator = Some(impersonator.into());
        self.read_only = true;
        self
    }

    /// Binds a multi-tenant identifier (`tid` claim) onto these JWT claims.
    #[must_use]
    pub fn with_tenant(mut self, tid: impl Into<String>) -> Self {
        self.tenant_id = Some(tid.into());
        self
    }

    /// Serializes claims into deterministic JSON for `HS256` / `EdDSA` token minting.
    pub fn to_json(&self) -> String {
        use std::fmt::Write as _;

        let mut out = String::from("{\"sub\":");
        write_escaped_str(&mut out, &self.sub);
        if let Some(name) = &self.name {
            out.push_str(",\"name\":");
            write_escaped_str(&mut out, name);
        }
        out.push_str(",\"roles\":[");
        for (idx, role) in self.roles.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_escaped_str(&mut out, role);
        }
        out.push(']');
        if let Some(agent_id) = &self.agent_id {
            out.push_str(",\"agent_id\":");
            write_escaped_str(&mut out, agent_id);
        }
        if let Some(delegation_id) = &self.delegation_id {
            out.push_str(",\"delegation_id\":");
            write_escaped_str(&mut out, delegation_id);
        }
        if !self.scopes.is_empty() {
            out.push_str(",\"scopes\":[");
            for (idx, scope) in self.scopes.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_str(&mut out, scope);
            }
            out.push(']');
        }
        if let Some(impersonator) = &self.impersonator {
            out.push_str(",\"imp\":");
            write_escaped_str(&mut out, impersonator);
        }
        if self.read_only {
            out.push_str(",\"ro\":true");
        }
        if let Some(tid) = &self.tenant_id {
            out.push_str(",\"tid\":");
            write_escaped_str(&mut out, tid);
        }
        if let Some(iss) = &self.iss {
            out.push_str(",\"iss\":");
            write_escaped_str(&mut out, iss);
        }
        if let Some(aud) = &self.aud {
            out.push_str(",\"aud\":");
            write_escaped_str(&mut out, aud);
        }
        let _ = write!(out, ",\"iat\":{},\"exp\":{}}}", self.iat, self.exp);
        out
    }

    /// Converts verified `JwtClaims` into a parsed `portico_core::Principal` and Cedar `RoleName`s
    /// using parse-don't-validate invariants.
    pub fn into_principal_and_roles(&self) -> Result<(Principal, Vec<RoleName>), TrustError> {
        let subject = UserId::parse(&self.sub).map_err(|e| TrustError::InvalidIdentityClaim {
            claim: "sub",
            reason: e.to_string(),
        })?;

        let roles = self
            .roles
            .iter()
            .map(|r| {
                RoleName::parse(r).map_err(|e| TrustError::InvalidIdentityClaim {
                    claim: "roles",
                    reason: e.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let principal = match (&self.agent_id, &self.delegation_id) {
            (Some(agent_raw), Some(deleg_raw)) => {
                let agent_id =
                    AgentId::parse(agent_raw).map_err(|e| TrustError::InvalidIdentityClaim {
                        claim: "agent_id",
                        reason: e.to_string(),
                    })?;
                let delegation_id = DelegationId::parse(deleg_raw).map_err(|e| {
                    TrustError::InvalidIdentityClaim {
                        claim: "delegation_id",
                        reason: e.to_string(),
                    }
                })?;
                let scopes = self
                    .scopes
                    .iter()
                    .map(|s| {
                        ActionName::parse(s).map_err(|e| TrustError::InvalidIdentityClaim {
                            claim: "scopes",
                            reason: e.to_string(),
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Principal::AgentOnBehalfOf {
                    agent_id,
                    subject,
                    delegation_id,
                    scopes,
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(TrustError::InvalidIdentityClaim {
                    claim: "delegation_id",
                    reason: "OBO JWT must include both 'agent_id' and 'delegation_id'".to_owned(),
                });
            }
            (None, None) => Principal::Human(subject),
        };

        Ok((principal, roles))
    }
}

/// Default key identifier (`kid`) attached to minted `HS256` JWT headers.
pub const DEFAULT_JWT_KID: &str = "portico-hs256-v1";
/// Default key identifier (`kid`) attached to minted asymmetric `EdDSA` (Ed25519) JWT headers.
pub const DEFAULT_ED25519_KID: &str = "portico-ed25519-v1";

#[derive(Clone)]
enum JwtKeyMaterial {
    Hs256(Vec<u8>),
    Ed25519Public([u8; 32]),
    Ed25519Keypair { seed: [u8; 32], public: [u8; 32] },
}

/// Zero-dependency RFC 7519 `HS256` + RFC 8037 `EdDSA` (Ed25519) OIDC/JWT verifier and minter
/// with `kid`-based key rotation and RFC 7517 JWKS discovery support.
#[derive(Clone)]
pub struct JwtVerifier {
    active_kid: String,
    keys: BTreeMap<String, JwtKeyMaterial>,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        f.debug_struct("JwtVerifier")
            .field("active_kid", &self.active_kid)
            .field("kids", &kids)
            .field("expected_issuer", &self.expected_issuer)
            .field("expected_audience", &self.expected_audience)
            .finish_non_exhaustive()
    }
}

impl JwtVerifier {
    /// Creates an `HS256` JWT verifier backed by `secret` under [`DEFAULT_JWT_KID`].
    pub fn new_hs256(secret: impl Into<Vec<u8>>) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(DEFAULT_JWT_KID.to_owned(), JwtKeyMaterial::Hs256(secret.into()));
        Self {
            active_kid: DEFAULT_JWT_KID.to_owned(),
            keys,
            expected_issuer: None,
            expected_audience: None,
        }
    }

    /// Creates an asymmetric `EdDSA` (Ed25519) JWT verifier and signer backed by a 32-byte seed.
    pub fn new_ed25519(seed: [u8; 32]) -> Self {
        let public = ed25519_public_key(&seed);
        let mut keys = BTreeMap::new();
        keys.insert(
            DEFAULT_ED25519_KID.to_owned(),
            JwtKeyMaterial::Ed25519Keypair { seed, public },
        );
        Self {
            active_kid: DEFAULT_ED25519_KID.to_owned(),
            keys,
            expected_issuer: None,
            expected_audience: None,
        }
    }

    /// Deterministically derives a 32-byte Ed25519 seed from a shared secret (dev / portal boot).
    pub fn ed25519_seed_from_secret(secret: &[u8]) -> [u8; 32] {
        let mut domain = Vec::with_capacity(24 + secret.len());
        domain.extend_from_slice(b"portico-ed25519-jwt-seed-v1:");
        domain.extend_from_slice(secret);
        sha256(&domain)
    }

    /// Fetches a remote RFC 7517 JWKS JSON document over HTTP/1.1 (`http://host:port/...`)
    /// and builds a [`JwtVerifier`] from its published `OKP` (`Ed25519`) and/or `oct` (`HS256`) keys.
    pub fn fetch_jwks_http(url: &str, timeout: Duration) -> Result<Self, TrustError> {
        let endpoint = HttpEndpoint::parse(url, 80).map_err(|reason| TrustError::MalformedJwt {
            reason: format!("invalid JWKS URL '{url}': {reason}"),
        })?;
        let resp = send_http1(
            &endpoint,
            "GET",
            "",
            &[("Accept", "application/json")],
            None,
            timeout,
        )
        .map_err(|reason| TrustError::MalformedJwt {
            reason: format!("JWKS HTTP fetch failed for '{url}': {reason}"),
        })?;
        if resp.status != 200 {
            return Err(TrustError::MalformedJwt {
                reason: format!("JWKS endpoint '{url}' returned HTTP {}", resp.status),
            });
        }
        Self::from_jwks_json(&resp.body)
    }

    /// Parses an RFC 7517 JWKS JSON document containing asymmetric `EdDSA` (`kty: "OKP"`,
    /// `crv: "Ed25519"`, `x: "<base64url>"`, optional `d`) and/or symmetric `HS256` (`kty: "oct"`)
    /// keys. The first key becomes the active signing `kid`; all keys verify incoming tokens.
    pub fn from_jwks_json(jwks_json: &str) -> Result<Self, TrustError> {
        if !jwks_json.trim_start().starts_with('{') {
            return Err(TrustError::MalformedJwt {
                reason: "JWKS must be a JSON object".to_owned(),
            });
        }

        let keys_marker = jwks_json
            .find("\"keys\"")
            .ok_or_else(|| TrustError::MalformedJwt {
                reason: "JWKS missing 'keys' array".to_owned(),
            })?;
        let after_keys = &jwks_json[keys_marker + 6..];
        let arr_start = after_keys
            .find('[')
            .ok_or_else(|| TrustError::MalformedJwt {
                reason: "JWKS 'keys' field is not an array".to_owned(),
            })?;
        let slice = &after_keys[arr_start + 1..];

        let mut keys = BTreeMap::new();
        let mut active_kid: Option<String> = None;
        let mut idx = 0usize;
        let sb = slice.as_bytes();
        while idx < sb.len() {
            while idx < sb.len() && matches!(sb[idx], b' ' | b'\t' | b'\r' | b'\n' | b',') {
                idx += 1;
            }
            if idx >= sb.len() || sb[idx] == b']' {
                break;
            }
            if sb[idx] != b'{' {
                return Err(TrustError::MalformedJwt {
                    reason: "JWKS 'keys' element must be a JSON object".to_owned(),
                });
            }
            let obj_start = idx;
            let mut in_str = false;
            let mut escaped = false;
            let mut depth = 0usize;
            while idx < sb.len() {
                let c = sb[idx];
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if c == b'\\' {
                        escaped = true;
                    } else if c == b'"' {
                        in_str = false;
                    }
                } else if c == b'"' {
                    in_str = true;
                } else if c == b'{' {
                    depth += 1;
                } else if c == b'}' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        idx += 1;
                        break;
                    }
                }
                idx += 1;
            }
            let obj_str = &slice[obj_start..idx];
            let obj = parse_flat_json_object(obj_str)?;
            let kty = match obj.get("kty") {
                Some(SimpleJson::Str(v)) => v.as_str(),
                _ => "",
            };
            let kid = match obj.get("kid") {
                Some(SimpleJson::Str(v)) if !v.trim().is_empty() => v.clone(),
                _ => {
                    return Err(TrustError::MalformedJwt {
                        reason: "JWK entry missing non-empty 'kid'".to_owned(),
                    });
                }
            };

            let material = match kty {
                "oct" => {
                    if let Some(SimpleJson::Str(alg)) = obj.get("alg")
                        && alg != "HS256"
                    {
                        return Err(TrustError::MalformedJwt {
                            reason: format!("unsupported oct JWK alg '{alg}'; expected 'HS256'"),
                        });
                    }
                    let k_b64 = match obj.get("k") {
                        Some(SimpleJson::Str(v)) if !v.trim().is_empty() => v.as_str(),
                        _ => {
                            return Err(TrustError::MalformedJwt {
                                reason: format!("JWK '{kid}' missing non-empty 'k' secret"),
                            });
                        }
                    };
                    let secret =
                        base64url_decode(k_b64).map_err(|reason| TrustError::MalformedJwt {
                            reason: format!("invalid base64url 'k' in JWK '{kid}': {reason}"),
                        })?;
                    JwtKeyMaterial::Hs256(secret)
                }
                "OKP" => {
                    match obj.get("crv") {
                        Some(SimpleJson::Str(crv)) if crv == "Ed25519" => {}
                        other => {
                            return Err(TrustError::MalformedJwt {
                                reason: format!(
                                    "unsupported OKP JWK crv {other:?}; expected 'Ed25519'"
                                ),
                            });
                        }
                    }
                    let x_b64 = match obj.get("x") {
                        Some(SimpleJson::Str(v)) if !v.trim().is_empty() => v.as_str(),
                        _ => {
                            return Err(TrustError::MalformedJwt {
                                reason: format!("Ed25519 JWK '{kid}' missing 'x' public key"),
                            });
                        }
                    };
                    let x_bytes =
                        base64url_decode(x_b64).map_err(|reason| TrustError::MalformedJwt {
                            reason: format!("invalid base64url 'x' in JWK '{kid}': {reason}"),
                        })?;
                    let public: [u8; 32] =
                        x_bytes
                            .try_into()
                            .map_err(|_| TrustError::MalformedJwt {
                                reason: format!("Ed25519 JWK '{kid}' 'x' must decode to 32 bytes"),
                            })?;
                    if let Some(SimpleJson::Str(d_b64)) = obj.get("d") {
                        let d_bytes = base64url_decode(d_b64).map_err(|reason| {
                            TrustError::MalformedJwt {
                                reason: format!("invalid base64url 'd' in JWK '{kid}': {reason}"),
                            }
                        })?;
                        let seed: [u8; 32] =
                            d_bytes
                                .try_into()
                                .map_err(|_| TrustError::MalformedJwt {
                                    reason: format!(
                                        "Ed25519 JWK '{kid}' 'd' must decode to 32 bytes"
                                    ),
                                })?;
                        JwtKeyMaterial::Ed25519Keypair { seed, public }
                    } else {
                        JwtKeyMaterial::Ed25519Public(public)
                    }
                }
                other => {
                    return Err(TrustError::MalformedJwt {
                        reason: format!("unsupported JWK kty '{other}'; expected 'OKP' or 'oct'"),
                    });
                }
            };

            if active_kid.is_none() {
                active_kid = Some(kid.clone());
            }
            keys.insert(kid, material);
        }

        let Some(active_kid) = active_kid else {
            return Err(TrustError::MalformedJwt {
                reason: "JWKS 'keys' array is empty".to_owned(),
            });
        };
        Ok(Self {
            active_kid,
            keys,
            expected_issuer: None,
            expected_audience: None,
        })
    }

    /// Renames the active signing key's `kid` (preserving its key material).
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        let next_kid = kid.into();
        if let Some(mat) = self.keys.remove(&self.active_kid) {
            self.keys.insert(next_kid.clone(), mat);
            self.active_kid = next_kid;
        }
        self
    }

    /// Adds a secondary/previous symmetric `HS256` verification key under `kid`.
    #[must_use]
    pub fn with_rotated_key(mut self, kid: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        self.keys
            .insert(kid.into(), JwtKeyMaterial::Hs256(secret.into()));
        self
    }

    /// Registers an asymmetric `Ed25519` signing/verification keypair under `kid`.
    #[must_use]
    pub fn with_ed25519_keypair(mut self, kid: impl Into<String>, seed: [u8; 32]) -> Self {
        let public = ed25519_public_key(&seed);
        self.keys
            .insert(kid.into(), JwtKeyMaterial::Ed25519Keypair { seed, public });
        self
    }

    /// Registers an asymmetric `Ed25519` public verification key under `kid` (verify-only).
    #[must_use]
    pub fn with_ed25519_public(mut self, kid: impl Into<String>, public: [u8; 32]) -> Self {
        self.keys
            .insert(kid.into(), JwtKeyMaterial::Ed25519Public(public));
        self
    }

    /// Performs zero-downtime asymmetric `Ed25519` key rotation:
    /// demotes any previous `Ed25519Keypair` entries to verify-only `Ed25519Public` (scrubbing old
    /// private seeds while keeping previously minted JWTs verifiable), installs `new_seed` under
    /// `new_kid`, promotes `new_kid` to `active_kid`, and returns the base64url public `x` key.
    pub fn rotate_ed25519_keypair(
        &mut self,
        new_kid: impl Into<String>,
        new_seed: [u8; 32],
    ) -> String {
        for mat in self.keys.values_mut() {
            if let JwtKeyMaterial::Ed25519Keypair { public, .. } = *mat {
                *mat = JwtKeyMaterial::Ed25519Public(public);
            }
        }
        let public = ed25519_public_key(&new_seed);
        let x_b64 = base64url_encode(&public);
        let kid = new_kid.into();
        self.keys
            .insert(kid.clone(), JwtKeyMaterial::Ed25519Keypair { seed: new_seed, public });
        self.active_kid = kid;
        x_b64
    }

    /// Merges all verification keys from another [`JwtVerifier`] (e.g. remote OIDC JWKS).
    #[must_use]
    pub fn merge_verifier(mut self, other: Self) -> Self {
        for (kid, mat) in other.keys {
            self.keys.entry(kid).or_insert(mat);
        }
        self
    }

    /// Returns the currently active signing key identifier (`kid`).
    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    /// Returns all known verification key identifiers in deterministic order.
    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.keys().map(String::as_str).collect()
    }

    /// Serializes safe RFC 7517 JWKS discovery metadata (`/.well-known/jwks.json`):
    /// - Publishes real public `Ed25519` (`kty: "OKP"`, `crv: "Ed25519"`, `x: "<base64url>"`)
    /// - Publishes `kid`/`alg` metadata for `HS256` keys without ever exposing symmetric `k` or private `d`.
    pub fn public_jwks_metadata_json(&self) -> String {
        let mut out = String::from("{\"keys\":[");
        for (idx, (kid, mat)) in self.keys.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let active = kid == &self.active_kid;
            match mat {
                JwtKeyMaterial::Hs256(_) => {
                    out.push_str("{\"kty\":\"oct\",\"alg\":\"HS256\",\"use\":\"sig\",\"kid\":");
                    write_escaped_str(&mut out, kid);
                }
                JwtKeyMaterial::Ed25519Public(public)
                | JwtKeyMaterial::Ed25519Keypair { public, .. } => {
                    let x_b64 = base64url_encode(public);
                    out.push_str(
                        "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"use\":\"sig\",\"kid\":",
                    );
                    write_escaped_str(&mut out, kid);
                    out.push_str(",\"x\":");
                    write_escaped_str(&mut out, &x_b64);
                }
            }
            if active {
                out.push_str(",\"active\":true}");
            } else {
                out.push_str(",\"active\":false}");
            }
        }
        out.push_str("]}");
        out
    }

    /// Requires verified tokens to carry an exact `iss` claim.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Requires verified tokens to carry an exact `aud` claim.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }

    /// Extracts the raw compact JWS token from an `Authorization: Bearer <token>` header.
    pub fn extract_bearer(authorization_header: &str) -> Option<&str> {
        let trimmed = authorization_header.trim();
        let (scheme, token) = trimmed.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("bearer") {
            let tok = token.trim();
            (!tok.is_empty()).then_some(tok)
        } else {
            None
        }
    }

    /// Mints a signed RFC 7519 `HS256` compact JWT from `claims`.
    pub fn mint_hs256(&self, claims: &JwtClaims) -> String {
        let (kid, secret) = match self.keys.get(&self.active_kid) {
            Some(JwtKeyMaterial::Hs256(s)) => (self.active_kid.as_str(), s.as_slice()),
            _ => self
                .keys
                .iter()
                .find_map(|(k, m)| match m {
                    JwtKeyMaterial::Hs256(s) => Some((k.as_str(), s.as_slice())),
                    _ => None,
                })
                .unwrap_or((self.active_kid.as_str(), &[][..])),
        };
        let mut header_json = String::from("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":");
        write_escaped_str(&mut header_json, kid);
        header_json.push('}');
        let header_b64 = base64url_encode(header_json.as_bytes());
        let payload_b64 = base64url_encode(claims.to_json().as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = hmac_sha256(secret, signing_input.as_bytes());
        let sig_b64 = base64url_encode(&sig);
        format!("{signing_input}.{sig_b64}")
    }

    /// Mints a signed RFC 8037 asymmetric `EdDSA` (Ed25519) compact JWT from `claims`.
    pub fn mint_eddsa(&self, claims: &JwtClaims) -> Result<String, TrustError> {
        let (kid, seed) = match self.keys.get(&self.active_kid) {
            Some(JwtKeyMaterial::Ed25519Keypair { seed, .. }) => (self.active_kid.as_str(), seed),
            _ => self
                .keys
                .iter()
                .find_map(|(k, m)| match m {
                    JwtKeyMaterial::Ed25519Keypair { seed, .. } => Some((k.as_str(), seed)),
                    _ => None,
                })
                .ok_or_else(|| TrustError::MalformedJwt {
                    reason: "no Ed25519 signing keypair configured on JwtVerifier".to_owned(),
                })?,
        };
        let mut header_json = String::from("{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":");
        write_escaped_str(&mut header_json, kid);
        header_json.push('}');
        let header_b64 = base64url_encode(header_json.as_bytes());
        let payload_b64 = base64url_encode(claims.to_json().as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = ed25519_sign(seed, signing_input.as_bytes());
        let sig_b64 = base64url_encode(&sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Verifies signature (`HS256` or `EdDSA`, selecting key by `kid` when present and
    /// preventing alg-confusion attacks), expiration, issuer, and audience at `now_unix`.
    pub fn verify_at(&self, token: &str, now_unix: u64) -> Result<JwtClaims, TrustError> {
        let mut parts = token.trim().split('.');
        let header_b64 = parts.next().ok_or_else(|| TrustError::MalformedJwt {
            reason: "missing header segment".to_owned(),
        })?;
        let payload_b64 = parts.next().ok_or_else(|| TrustError::MalformedJwt {
            reason: "missing payload segment".to_owned(),
        })?;
        let sig_b64 = parts.next().ok_or_else(|| TrustError::MalformedJwt {
            reason: "missing signature segment".to_owned(),
        })?;
        if parts.next().is_some() {
            return Err(TrustError::MalformedJwt {
                reason: "JWT must contain exactly 3 dot-separated segments".to_owned(),
            });
        }

        let header_bytes =
            base64url_decode(header_b64).map_err(|reason| TrustError::MalformedJwt { reason })?;
        let header_str =
            String::from_utf8(header_bytes).map_err(|_| TrustError::MalformedJwt {
                reason: "JWT header is not valid UTF-8".to_owned(),
            })?;
        let header_obj = parse_flat_json_object(&header_str)?;
        let alg = match header_obj.get("alg") {
            Some(SimpleJson::Str(alg)) if alg == "HS256" || alg == "EdDSA" => alg.as_str(),
            Some(SimpleJson::Str(other)) => {
                return Err(TrustError::MalformedJwt {
                    reason: format!("unsupported JWT alg '{other}'; expected 'EdDSA' or 'HS256'"),
                });
            }
            _ => {
                return Err(TrustError::MalformedJwt {
                    reason: "JWT header missing string 'alg' field".to_owned(),
                });
            }
        };

        let key_material: &JwtKeyMaterial = match header_obj.get("kid") {
            Some(SimpleJson::Str(kid)) => self.keys.get(kid).ok_or_else(|| {
                TrustError::MalformedJwt {
                    reason: format!("unknown JWT kid '{kid}'"),
                }
            })?,
            None => self.keys.get(&self.active_kid).ok_or_else(|| {
                TrustError::MalformedJwt {
                    reason: "no active JWT verification key configured".to_owned(),
                }
            })?,
            Some(_) => {
                return Err(TrustError::MalformedJwt {
                    reason: "JWT header 'kid' must be a string".to_owned(),
                });
            }
        };

        let signing_input = format!("{header_b64}.{payload_b64}");
        let provided_sig =
            base64url_decode(sig_b64).map_err(|reason| TrustError::MalformedJwt { reason })?;

        match (alg, key_material) {
            ("HS256", JwtKeyMaterial::Hs256(secret)) => {
                let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
                if !ct_eq(&expected_sig, &provided_sig) {
                    return Err(TrustError::InvalidSignature {
                        reason: "JWT HS256 signature verification failed",
                    });
                }
            }
            (
                "EdDSA",
                JwtKeyMaterial::Ed25519Public(public)
                | JwtKeyMaterial::Ed25519Keypair { public, .. },
            ) => {
                let sig_arr: [u8; 64] =
                    provided_sig
                        .try_into()
                        .map_err(|_| TrustError::InvalidSignature {
                            reason: "EdDSA signature must be 64 bytes",
                        })?;
                if !ed25519_verify(public, signing_input.as_bytes(), &sig_arr) {
                    return Err(TrustError::InvalidSignature {
                        reason: "JWT EdDSA (Ed25519) signature verification failed",
                    });
                }
            }
            (hdr_alg, _) => {
                return Err(TrustError::InvalidSignature {
                    reason: if hdr_alg == "EdDSA" {
                        "JWT header alg 'EdDSA' does not match symmetric key material"
                    } else {
                        "JWT header alg 'HS256' does not match asymmetric Ed25519 key material"
                    },
                });
            }
        }

        let payload_bytes =
            base64url_decode(payload_b64).map_err(|reason| TrustError::MalformedJwt { reason })?;
        let payload_str =
            String::from_utf8(payload_bytes).map_err(|_| TrustError::MalformedJwt {
                reason: "JWT payload is not valid UTF-8".to_owned(),
            })?;
        let obj = parse_flat_json_object(&payload_str)?;

        let sub = match obj.get("sub") {
            Some(SimpleJson::Str(s)) if !s.trim().is_empty() => s.clone(),
            _ => {
                return Err(TrustError::MalformedJwt {
                    reason: "JWT payload missing non-empty string 'sub'".to_owned(),
                });
            }
        };
        let exp = match obj.get("exp") {
            Some(SimpleJson::U64(v)) => *v,
            _ => {
                return Err(TrustError::MalformedJwt {
                    reason: "JWT payload missing integer 'exp'".to_owned(),
                });
            }
        };
        if now_unix >= exp {
            return Err(TrustError::JwtExpired { exp, now: now_unix });
        }

        let iat = match obj.get("iat") {
            Some(SimpleJson::U64(v)) => *v,
            _ => 0,
        };
        let iss = match obj.get("iss") {
            Some(SimpleJson::Str(s)) => Some(s.clone()),
            _ => None,
        };
        let aud = match obj.get("aud") {
            Some(SimpleJson::Str(s)) => Some(s.clone()),
            _ => None,
        };

        if let Some(expected) = &self.expected_issuer
            && iss.as_deref() != Some(expected.as_str())
        {
            return Err(TrustError::JwtClaimMismatch {
                claim: "iss",
                expected: expected.clone(),
                actual: iss.unwrap_or_else(|| "<missing>".to_owned()),
            });
        }
        if let Some(expected) = &self.expected_audience
            && aud.as_deref() != Some(expected.as_str())
        {
            return Err(TrustError::JwtClaimMismatch {
                claim: "aud",
                expected: expected.clone(),
                actual: aud.unwrap_or_else(|| "<missing>".to_owned()),
            });
        }

        let name = match obj.get("name") {
            Some(SimpleJson::Str(s)) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        };
        let roles = match obj.get("roles") {
            Some(SimpleJson::StrArray(arr)) => arr.clone(),
            Some(SimpleJson::Str(single)) if !single.trim().is_empty() => vec![single.clone()],
            _ => Vec::new(),
        };
        let agent_id = match obj.get("agent_id").or_else(|| obj.get("act")) {
            Some(SimpleJson::Str(s)) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        };
        let delegation_id = match obj.get("delegation_id") {
            Some(SimpleJson::Str(s)) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        };
        let scopes = match obj.get("scopes") {
            Some(SimpleJson::StrArray(arr)) => arr.clone(),
            Some(SimpleJson::Str(space_delimited)) => space_delimited
                .split_whitespace()
                .map(ToOwned::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        let impersonator = match obj.get("imp") {
            Some(SimpleJson::Str(s)) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        };
        let read_only = matches!(obj.get("ro"), Some(SimpleJson::Bool(true)));
        let tenant_id = match obj.get("tid") {
            Some(SimpleJson::Str(s)) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        };

        Ok(JwtClaims {
            sub,
            name,
            roles,
            agent_id,
            delegation_id,
            scopes,
            impersonator,
            read_only,
            tenant_id,
            iss,
            aud,
            iat,
            exp,
        })
    }

    /// Verifies a JWT using the current Unix clock.
    pub fn verify(&self, token: &str) -> Result<JwtClaims, TrustError> {
        self.verify_at(token, now_unix_secs())
    }
}

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency JSON Object Parser for JWT Header & Claims
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum SimpleJson {
    Str(String),
    U64(u64),
    Bool(bool),
    StrArray(Vec<String>),
    Other,
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), TrustError> {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(TrustError::MalformedJwt {
                reason: format!(
                    "expected '{}' at JSON byte {}",
                    char::from(expected),
                    self.pos
                ),
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, TrustError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(TrustError::MalformedJwt {
                            reason: "unterminated JSON escape".to_owned(),
                        });
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(TrustError::MalformedJwt {
                                    reason: "truncated \\u escape".to_owned(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| TrustError::MalformedJwt {
                                    reason: "invalid \\u escape".to_owned(),
                                })?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                TrustError::MalformedJwt {
                                    reason: format!("invalid \\u{hex} escape"),
                                }
                            })?;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        other => out.push(char::from(other)),
                    }
                }
                _ => {
                    // Preserve UTF-8 multibyte sequences intact.
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        TrustError::MalformedJwt {
                            reason: "invalid UTF-8 in JSON string".to_owned(),
                        }
                    })?;
                    let ch = s.chars().next().ok_or_else(|| TrustError::MalformedJwt {
                        reason: "unexpected EOF in JSON string".to_owned(),
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(TrustError::MalformedJwt {
            reason: "unterminated JSON string".to_owned(),
        })
    }

    fn parse_value(&mut self) -> Result<SimpleJson, TrustError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(SimpleJson::Str),
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_digit()
                        || matches!(self.bytes[self.pos], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    self.pos += 1;
                }
                let raw = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("");
                Ok(raw.parse::<u64>().map_or(SimpleJson::Other, SimpleJson::U64))
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(SimpleJson::StrArray(items));
                }
                let mut all_strings = true;
                loop {
                    match self.parse_value()? {
                        SimpleJson::Str(s) => items.push(s),
                        _ => all_strings = false,
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => {
                            return Err(TrustError::MalformedJwt {
                                reason: "malformed JSON array in JWT".to_owned(),
                            });
                        }
                    }
                }
                Ok(if all_strings {
                    SimpleJson::StrArray(items)
                } else {
                    SimpleJson::Other
                })
            }
            Some(b'{') => {
                self.skip_nested_object()?;
                Ok(SimpleJson::Other)
            }
            Some(b't' | b'f' | b'n' | b'-') => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && !matches!(self.bytes[self.pos], b',' | b'}' | b']')
                    && !self.bytes[self.pos].is_ascii_whitespace()
                {
                    self.pos += 1;
                }
                let raw = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("");
                Ok(match raw {
                    "true" => SimpleJson::Bool(true),
                    "false" => SimpleJson::Bool(false),
                    _ => SimpleJson::Other,
                })
            }
            _ => Err(TrustError::MalformedJwt {
                reason: format!("unexpected JSON token at byte {}", self.pos),
            }),
        }
    }

    fn skip_nested_object(&mut self) -> Result<(), TrustError> {
        self.expect(b'{')?;
        let mut depth = 1usize;
        while self.pos < self.bytes.len() && depth > 0 {
            match self.bytes[self.pos] {
                b'"' => {
                    let _ = self.parse_string()?;
                }
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    self.pos += 1;
                }
                _ => self.pos += 1,
            }
        }
        if depth == 0 {
            Ok(())
        } else {
            Err(TrustError::MalformedJwt {
                reason: "unterminated nested JSON object".to_owned(),
            })
        }
    }
}

fn parse_flat_json_object(input: &str) -> Result<BTreeMap<String, SimpleJson>, TrustError> {
    let mut cur = JsonCursor::new(input);
    cur.expect(b'{')?;
    cur.skip_ws();
    let mut map = BTreeMap::new();
    if cur.peek() == Some(b'}') {
        return Ok(map);
    }
    loop {
        let key = cur.parse_string()?;
        cur.expect(b':')?;
        let val = cur.parse_value()?;
        map.insert(key, val);
        cur.skip_ws();
        match cur.peek() {
            Some(b',') => cur.pos += 1,
            Some(b'}') => {
                break;
            }
            _ => {
                return Err(TrustError::MalformedJwt {
                    reason: format!("expected ',' or '}}' at JSON byte {}", cur.pos),
                });
            }
        }
    }
    Ok(map)
}

/// Caching remote OIDC JWKS verifier (`/.well-known/jwks.json`) with configurable TTL
/// and automatic single-shot refresh on unknown `kid` rotation misses.
#[derive(Clone)]
pub struct RemoteJwksCache {
    url: String,
    ttl: Duration,
    timeout: Duration,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
    state: Arc<RwLock<CachedJwksState>>,
}

#[derive(Default)]
struct CachedJwksState {
    verifier: Option<JwtVerifier>,
    fetched_at: Option<Instant>,
    fetch_count: u64,
}

impl RemoteJwksCache {
    /// Creates a new caching verifier backed by a remote HTTP JWKS endpoint.
    pub fn new(url: impl Into<String>, ttl: Duration, timeout: Duration) -> Self {
        Self {
            url: url.into(),
            ttl,
            timeout,
            expected_issuer: None,
            expected_audience: None,
            state: Arc::new(RwLock::new(CachedJwksState::default())),
        }
    }

    /// Requires verified tokens to carry an exact `iss` claim.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Requires verified tokens to carry an exact `aud` claim.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }

    /// Returns the number of remote JWKS HTTP fetches performed so far.
    pub fn fetch_count(&self) -> u64 {
        self.state.read().map_or(0, |g| g.fetch_count)
    }

    /// Forces an immediate refresh of the remote JWKS document.
    pub fn refresh(&self) -> Result<JwtVerifier, TrustError> {
        let mut verifier = JwtVerifier::fetch_jwks_http(&self.url, self.timeout)?;
        if let Some(ref iss) = self.expected_issuer {
            verifier = verifier.with_issuer(iss.clone());
        }
        if let Some(ref aud) = self.expected_audience {
            verifier = verifier.with_audience(aud.clone());
        }
        if let Ok(mut guard) = self.state.write() {
            guard.verifier = Some(verifier.clone());
            guard.fetched_at = Some(Instant::now());
            guard.fetch_count += 1;
        }
        Ok(verifier)
    }

    /// Verifies `token` using the cached JWKS verifier, fetching on initial miss or TTL expiry,
    /// and performing a single automatic re-fetch if verification fails with an unknown `kid`.
    pub fn verify_or_refresh(&self, token: &str) -> Result<JwtClaims, TrustError> {
        let cached = self.state.read().ok().and_then(|g| {
            let fresh = g.fetched_at.is_some_and(|t| t.elapsed() < self.ttl);
            if fresh { g.verifier.clone() } else { None }
        });

        let verifier = match cached {
            Some(v) => v,
            None => self.refresh()?,
        };

        match verifier.verify(token) {
            Ok(claims) => Ok(claims),
            Err(TrustError::MalformedJwt { ref reason }) if reason.starts_with("unknown JWT kid") => {
                let refreshed = self.refresh()?;
                refreshed.verify(token)
            }
            Err(err) => Err(err),
        }
    }
}

/// Computes the RFC 7636 OIDC PKCE `S256` code challenge (`BASE64URL-ENCODE(SHA256(ASCII(verifier)))`)
/// with no padding.
pub fn compute_pkce_s256(code_verifier: &str) -> String {
    base64url_encode(&sha256(code_verifier.as_bytes()))
}

/// Verifies an RFC 7636 OIDC PKCE `S256` `code_verifier` against `code_challenge` using
/// strict verifier syntax/length validation (`43..=128` unreserved ASCII characters) and
/// constant-time digest comparison.
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    let valid_len = (43..=128).contains(&code_verifier.len());
    let valid_chars = code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid_len || !valid_chars {
        return false;
    }
    let expected = compute_pkce_s256(code_verifier);
    ct_eq(expected.as_bytes(), code_challenge.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_jwks_cache_caches_keys_and_refreshes_on_kid_miss() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

        let seed_v1 = JwtVerifier::ed25519_seed_from_secret(b"oidc-idp-seed-v1");
        let seed_v2 = JwtVerifier::ed25519_seed_from_secret(b"oidc-idp-seed-v2");
        let mut idp_v1 = JwtVerifier::new_ed25519(seed_v1);
        let tok_v1 = idp_v1
            .mint_eddsa(&JwtClaims {
                sub: "alice".to_owned(),
                name: Some("Alice Chen".to_owned()),
                roles: vec!["data_owner".to_owned()],
                iss: Some("https://idp.portico.local".to_owned()),
                aud: Some("portico-portal".to_owned()),
                exp: now_unix_secs() + 300,
                iat: now_unix_secs(),
                agent_id: None,
                delegation_id: None,
                scopes: Vec::new(),
                impersonator: None,
                read_only: false,
                tenant_id: None,
            })
            .expect("mint v1 eddsa");
        let jwks_v1 = idp_v1.public_jwks_metadata_json();

        idp_v1.rotate_ed25519_keypair("idp-ed25519-v2", seed_v2);
        let tok_v2 = idp_v1
            .mint_eddsa(&JwtClaims {
                sub: "carol".to_owned(),
                name: Some("Carol Vance".to_owned()),
                roles: vec!["enterprise_data_governor".to_owned()],
                iss: Some("https://idp.portico.local".to_owned()),
                aud: Some("portico-portal".to_owned()),
                exp: now_unix_secs() + 300,
                iat: now_unix_secs(),
                agent_id: None,
                delegation_id: None,
                scopes: Vec::new(),
                impersonator: None,
                read_only: false,
                tenant_id: None,
            })
            .expect("mint v2 eddsa");
        let jwks_v2 = idp_v1.public_jwks_metadata_json();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock OIDC JWKS");
        let addr = listener.local_addr().expect("local addr");
        let req_idx = Arc::new(AtomicUsize::new(0));
        let req_idx_srv = Arc::clone(&req_idx);

        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept jwks client");
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let n = req_idx_srv.fetch_add(1, Ordering::SeqCst);
                let body = if n == 0 { &jwks_v1 } else { &jwks_v2 };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cache = RemoteJwksCache::new(
            format!("http://{addr}/.well-known/jwks.json"),
            Duration::from_secs(60),
            Duration::from_secs(2),
        )
        .with_issuer("https://idp.portico.local")
        .with_audience("portico-portal");

        // First token fetches JWKS v1 (fetch_count == 1) and caches it
        let c1 = cache.verify_or_refresh(&tok_v1).expect("v1 token verifies");
        assert_eq!(c1.sub, "alice");
        assert_eq!(cache.fetch_count(), 1);

        // Repeat verification hits cache without re-fetching
        let c1_again = cache.verify_or_refresh(&tok_v1).expect("cached v1 verifies");
        assert_eq!(c1_again.sub, "alice");
        assert_eq!(cache.fetch_count(), 1);

        // Rotated v2 token misses kid -> triggers single auto-refresh -> verifies!
        let c2 = cache
            .verify_or_refresh(&tok_v2)
            .expect("v2 token refreshes and verifies");
        assert_eq!(c2.sub, "carol");
        assert_eq!(cache.fetch_count(), 2);

        let _ = srv.join();
    }

    #[test]
    fn bff_header_signer_signs_verifies_and_rejects_tampering_or_skew() {
        let signer = BffHeaderSigner::new(b"test-bff-secret").with_max_skew_secs(60);
        let ctx = BffSignedContext {
            method: "POST",
            path: "/orders/ALG-401/toggle?symbol=NVDA",
            principal: "alice",
            display_name: "Alice Chen",
            role: "data_owner",
            rls_venue: "",
            can_write: true,
            actor: "alice",
            subject: "alice",
            delegation: "",
            tenant_id: None,
        };

        let sig = signer.sign_at(&ctx, 1_700_000_000);
        assert!(sig.starts_with("v1="));
        assert_eq!(sig.len(), 3 + 64);

        // Valid verification within skew window (note query stripped from path).
        let ctx_no_query = BffSignedContext {
            path: "/orders/ALG-401/toggle",
            ..ctx
        };
        signer
            .verify_at(&ctx_no_query, "1700000000", &sig, 1_700_000_030)
            .expect("valid signature should verify");

        // Spoofing X-Portico-Can-Write or X-Portico-Rls-Venue must fail.
        let tampered_write = BffSignedContext {
            can_write: false,
            ..ctx_no_query.clone()
        };
        assert!(matches!(
            signer.verify_at(&tampered_write, "1700000000", &sig, 1_700_000_030),
            Err(TrustError::InvalidSignature { .. })
        ));

        let tampered_rls = BffSignedContext {
            rls_venue: "IEX",
            ..ctx_no_query.clone()
        };
        assert!(matches!(
            signer.verify_at(&tampered_rls, "1700000000", &sig, 1_700_000_030),
            Err(TrustError::InvalidSignature { .. })
        ));

        // Replay outside clock skew window must fail.
        assert!(matches!(
            signer.verify_at(&ctx_no_query, "1700000000", &sig, 1_700_000_120),
            Err(TrustError::TimestampSkew { .. })
        ));
    }

    #[test]
    fn jwt_verifier_round_trips_human_and_obo_agent_tokens_and_rejects_expired_or_tampered() {
        let verifier = JwtVerifier::new_hs256(b"jwt-secret-key")
            .with_issuer("https://idp.portico.internal")
            .with_audience("portico-portal");

        let human_claims = JwtClaims {
            sub: "maya.patel".to_owned(),
            name: Some("Maya Patel".to_owned()),
            roles: vec!["data_owner".to_owned()],
            agent_id: None,
            delegation_id: None,
            scopes: Vec::new(),
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: Some("https://idp.portico.internal".to_owned()),
            aud: Some("portico-portal".to_owned()),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        };
        let token = verifier.mint_hs256(&human_claims);
        assert_eq!(
            JwtVerifier::extract_bearer(&format!("Bearer {token}")),
            Some(token.as_str())
        );

        let decoded_claims = verifier
            .verify_at(&token, 1_700_000_100)
            .expect("valid human JWT");
        assert_eq!(decoded_claims, human_claims);
        let (principal, roles) = decoded_claims
            .into_principal_and_roles()
            .expect("valid principal");
        assert_eq!(principal.actor_id(), "maya.patel");
        assert!(!principal.is_agent());
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].as_str(), "data_owner");

        // OBO agent JWT
        let obo_claims = JwtClaims {
            sub: "alice".to_owned(),
            name: Some("SQL Copilot (JWT OBO)".to_owned()),
            roles: vec!["data_owner".to_owned()],
            agent_id: Some("sql-copilot".to_owned()),
            delegation_id: Some("del-jwt-99".to_owned()),
            scopes: vec!["Action::QueryPaged".to_owned(), "Action::Search".to_owned()],
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: Some("https://idp.portico.internal".to_owned()),
            aud: Some("portico-portal".to_owned()),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        };
        let obo_token = verifier.mint_hs256(&obo_claims);
        let verified_obo = verifier
            .verify_at(&obo_token, 1_700_000_100)
            .expect("valid OBO JWT");
        let (obo_principal, _) = verified_obo
            .into_principal_and_roles()
            .expect("valid OBO principal");
        assert!(obo_principal.is_agent());
        assert_eq!(obo_principal.actor_id(), "sql-copilot");
        assert_eq!(
            obo_principal.subject_id().map(UserId::as_str),
            Some("alice")
        );
        assert_eq!(
            obo_principal.delegation_id().map(DelegationId::as_str),
            Some("del-jwt-99")
        );

        // Expired token rejected
        assert!(matches!(
            verifier.verify_at(&token, 1_700_003_600),
            Err(TrustError::JwtExpired { .. })
        ));

        // Tampered payload rejected
        let mut segments: Vec<&str> = token.split('.').collect();
        let forged_payload = base64url_encode(
            br#"{"sub":"admin","roles":["enterprise_data_governor"],"iss":"https://idp.portico.internal","aud":"portico-portal","exp":1700003600}"#,
        );
        segments[1] = &forged_payload;
        let forged = segments.join(".");
        assert!(matches!(
            verifier.verify_at(&forged, 1_700_000_100),
            Err(TrustError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn trace_context_parses_generates_and_propagates_child_spans() {
        let root = TraceContext::generate();
        assert_eq!(root.trace_id().len(), 32);
        assert_eq!(root.span_id().len(), 16);
        let tp = root.traceparent();
        assert!(tp.starts_with("00-"));
        assert!(tp.ends_with("-01"));

        let parsed = TraceContext::parse_traceparent(&tp).expect("valid W3C traceparent");
        assert_eq!(parsed, root);

        let child = TraceContext::from_header_or_new(Some(&tp));
        assert_eq!(child.trace_id(), root.trace_id());
        assert_ne!(child.span_id(), root.span_id());

        // Rejects malformed / all-zero traceparents and falls back to fresh trace
        assert!(TraceContext::parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none());
        assert!(TraceContext::parse_traceparent("invalid").is_none());
        let fresh = TraceContext::from_header_or_new(Some("not-a-traceparent"));
        assert_eq!(fresh.trace_id().len(), 32);
    }

    #[test]
    fn jwt_verifier_supports_kid_rotation_and_jwks_parsing() {
        let claims = JwtClaims {
            sub: "alice".to_owned(),
            name: Some("Alice".to_owned()),
            roles: vec!["data_owner".to_owned()],
            agent_id: None,
            delegation_id: None,
            scopes: Vec::new(),
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: None,
            aud: None,
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        };

        let old_verifier = JwtVerifier::new_hs256(b"old-secret-v1").with_kid("k-v1");
        let old_token = old_verifier.mint_hs256(&claims);

        let rotated = JwtVerifier::new_hs256(b"new-secret-v2")
            .with_kid("k-v2")
            .with_rotated_key("k-v1", b"old-secret-v1");
        let new_token = rotated.mint_hs256(&claims);

        // Both old (k-v1) and new (k-v2) tokens verify cleanly during rotation window!
        assert_eq!(
            rotated.verify_at(&old_token, 1_700_000_100).expect("old kid"),
            claims
        );
        assert_eq!(
            rotated.verify_at(&new_token, 1_700_000_100).expect("new kid"),
            claims
        );

        // Unknown kid fails closed
        let rogue = JwtVerifier::new_hs256(b"rogue").with_kid("k-unknown");
        let rogue_tok = rogue.mint_hs256(&claims);
        assert!(matches!(
            rotated.verify_at(&rogue_tok, 1_700_000_100),
            Err(TrustError::MalformedJwt { .. })
        ));

        // JWKS JSON parsing & safe public discovery metadata (never exposes `k`)
        let k2_b64 = base64url_encode(b"new-secret-v2");
        let k1_b64 = base64url_encode(b"old-secret-v1");
        let jwks = format!(
            "{{\"keys\":[{{\"kty\":\"oct\",\"alg\":\"HS256\",\"kid\":\"k-v2\",\"k\":\"{k2_b64}\"}},{{\"kty\":\"oct\",\"alg\":\"HS256\",\"kid\":\"k-v1\",\"k\":\"{k1_b64}\"}}]}}"
        );
        let parsed = JwtVerifier::from_jwks_json(&jwks).expect("parse jwks");
        assert_eq!(parsed.active_kid(), "k-v2");
        assert_eq!(parsed.verify_at(&old_token, 1_700_000_100).unwrap(), claims);
        assert_eq!(parsed.verify_at(&new_token, 1_700_000_100).unwrap(), claims);

        let meta = parsed.public_jwks_metadata_json();
        assert!(meta.contains("\"kid\":\"k-v2\",\"active\":true"));
        assert!(meta.contains("\"kid\":\"k-v1\",\"active\":false"));
        assert!(!meta.contains(&k2_b64), "public JWKS metadata must never leak symmetric keys");
    }

    #[test]
    fn jwt_verifier_supports_ed25519_eddsa_okp_jwks_and_remote_http_fetch() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::thread;

        let claims = JwtClaims {
            sub: "alice".to_owned(),
            name: Some("Alice Chen".to_owned()),
            roles: vec!["data_owner".to_owned()],
            agent_id: None,
            delegation_id: None,
            scopes: Vec::new(),
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: Some("https://idp.portico.internal".to_owned()),
            aud: Some("portico-portal".to_owned()),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        };

        let seed = JwtVerifier::ed25519_seed_from_secret(b"portico-test-ed25519-secret");
        let signer = JwtVerifier::new_ed25519(seed)
            .with_issuer("https://idp.portico.internal")
            .with_audience("portico-portal");
        let ed_token = signer.mint_eddsa(&claims).expect("mint EdDSA JWT");
        assert_eq!(signer.verify_at(&ed_token, 1_700_000_100).unwrap(), claims);

        // Publish public OKP JWKS JSON over a real loopback HTTP server and verify remotely!
        let public_jwks = signer.public_jwks_metadata_json();
        assert!(public_jwks.contains("\"kty\":\"OKP\""));
        assert!(public_jwks.contains("\"crv\":\"Ed25519\""));
        assert!(public_jwks.contains("\"x\":\""));
        assert!(!public_jwks.contains("\"d\""), "never expose private d in public JWKS");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind jwks server");
        let addr = listener.local_addr().expect("addr");
        let body_clone = public_jwks.clone();
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_clone.len(),
                    body_clone
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let remote_url = format!("http://{addr}/.well-known/jwks.json");
        let remote_verifier =
            JwtVerifier::fetch_jwks_http(&remote_url, Duration::from_secs(2))
                .expect("fetch remote OKP JWKS")
                .with_issuer("https://idp.portico.internal")
                .with_audience("portico-portal");
        srv.join().expect("jwks server");

        // Verify-only remote verifier validates the EdDSA JWT using only the public OKP `x` key!
        assert_eq!(
            remote_verifier.verify_at(&ed_token, 1_700_000_100).unwrap(),
            claims
        );
        // Verify-only verifier cannot sign new EdDSA tokens (has no private seed)
        assert!(remote_verifier.mint_eddsa(&claims).is_err());

        // Alg-confusion attack (signing an Ed25519 kid as HS256) must fail closed!
        let confused_hdr = base64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"portico-ed25519-v1"}"#);
        let payload_b64 = ed_token.split('.').nth(1).unwrap();
        let fake_sig = base64url_encode(&[0u8; 32]);
        let confused_tok = format!("{confused_hdr}.{payload_b64}.{fake_sig}");
        assert!(matches!(
            remote_verifier.verify_at(&confused_tok, 1_700_000_100),
            Err(TrustError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn jwt_verifier_zero_downtime_ed25519_key_rotation() {
        let seed_v1 = JwtVerifier::ed25519_seed_from_secret(b"seed-v1");
        let seed_v2 = JwtVerifier::ed25519_seed_from_secret(b"seed-v2");
        let mut verifier = JwtVerifier::new_ed25519(seed_v1);

        let claims = JwtClaims {
            sub: "carol".to_owned(),
            name: Some("Carol Vance".to_owned()),
            roles: vec!["enterprise_data_governor".to_owned()],
            agent_id: None,
            delegation_id: None,
            scopes: vec![],
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: None,
            aud: None,
            iat: 1_700_000_000,
            exp: 1_700_000_900,
        };
        let tok_v1 = verifier.mint_eddsa(&claims).expect("mint v1");
        let pub_x_v2 = verifier.rotate_ed25519_keypair("portico-ed25519-v2", seed_v2);
        assert_eq!(verifier.active_kid(), "portico-ed25519-v2");
        assert!(!pub_x_v2.is_empty());

        let tok_v2 = verifier.mint_eddsa(&claims).expect("mint v2");
        assert_ne!(tok_v1, tok_v2);
        // Both pre-rotation (v1) and post-rotation (v2) tokens verify cleanly!
        assert_eq!(verifier.verify_at(&tok_v1, 1_700_000_100).unwrap(), claims);
        assert_eq!(verifier.verify_at(&tok_v2, 1_700_000_100).unwrap(), claims);

        let jwks = verifier.public_jwks_metadata_json();
        assert!(jwks.contains("\"kid\":\"portico-ed25519-v1\""));
        assert!(jwks.contains("\"kid\":\"portico-ed25519-v2\""));
    }

    #[test]
    fn jwt_claims_impersonation_round_trips_and_legacy_tokens_default_cleanly() {
        let base_claims = JwtClaims {
            sub: "bob".to_owned(),
            name: Some("Bob Rivera".to_owned()),
            roles: vec!["data_consumer".to_owned()],
            agent_id: None,
            delegation_id: None,
            scopes: Vec::new(),
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: Some("https://idp.portico.internal".to_owned()),
            aud: Some("portico-portal".to_owned()),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        };

        // Non-impersonated claims must omit `"imp"` and `"ro"` so existing tokens stay identical.
        assert!(!base_claims.is_impersonated());
        let plain_json = base_claims.to_json();
        assert!(!plain_json.contains("\"imp\""));
        assert!(!plain_json.contains("\"ro\""));

        // Impersonated Read-Only "View As" claims serialize `"imp":"carol","ro":true` and round-trip.
        let imp_claims = base_claims.with_read_only_impersonation("carol");
        assert!(imp_claims.is_impersonated());
        assert_eq!(imp_claims.impersonator.as_deref(), Some("carol"));
        assert!(imp_claims.read_only);
        let imp_json = imp_claims.to_json();
        assert!(
            imp_json.contains("\"imp\":\"carol\",\"ro\":true"),
            "serialized impersonation claims must include imp+ro: {imp_json}"
        );

        // Round-trip through Ed25519 (EdDSA)
        let seed = JwtVerifier::ed25519_seed_from_secret(b"impersonation-ed25519-seed");
        let ed_verifier = JwtVerifier::new_ed25519(seed)
            .with_issuer("https://idp.portico.internal")
            .with_audience("portico-portal");
        let ed_tok = ed_verifier
            .mint_eddsa(&imp_claims)
            .expect("mint EdDSA impersonation JWT");
        let ed_decoded = ed_verifier
            .verify_at(&ed_tok, 1_700_000_100)
            .expect("verify EdDSA impersonation JWT");
        assert_eq!(ed_decoded, imp_claims);
        assert!(ed_decoded.is_impersonated());
        assert!(ed_decoded.read_only);

        // Round-trip through HS256
        let hs_verifier = JwtVerifier::new_hs256(b"impersonation-hs256-secret")
            .with_issuer("https://idp.portico.internal")
            .with_audience("portico-portal");
        let hs_tok = hs_verifier.mint_hs256(&imp_claims);
        let hs_decoded = hs_verifier
            .verify_at(&hs_tok, 1_700_000_100)
            .expect("verify HS256 impersonation JWT");
        assert_eq!(hs_decoded, imp_claims);

        // Legacy JWT without `"imp"` or `"ro"` parses cleanly to `impersonator: None, read_only: false`.
        let legacy_hdr =
            base64url_encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"portico-ed25519-v1"}"#);
        let legacy_payload = base64url_encode(
            br#"{"sub":"bob","roles":["data_consumer"],"iss":"https://idp.portico.internal","aud":"portico-portal","iat":1700000000,"exp":1700003600}"#,
        );
        let signing_input = format!("{legacy_hdr}.{legacy_payload}");
        let sig = ed25519_sign(&seed, signing_input.as_bytes());
        let legacy_tok = format!("{signing_input}.{}", base64url_encode(&sig));
        let legacy_decoded = ed_verifier
            .verify_at(&legacy_tok, 1_700_000_100)
            .expect("verify legacy JWT without imp/ro");
        assert_eq!(legacy_decoded.sub, "bob");
        assert_eq!(legacy_decoded.impersonator, None);
        assert!(!legacy_decoded.read_only);
        assert!(!legacy_decoded.is_impersonated());

        // Explicit `"ro":false` parses cleanly to `read_only: false`.
        let explicit_ro_false_payload = base64url_encode(
            br#"{"sub":"bob","roles":["data_consumer"],"ro":false,"iss":"https://idp.portico.internal","aud":"portico-portal","iat":1700000000,"exp":1700003600}"#,
        );
        let ro_false_input = format!("{legacy_hdr}.{explicit_ro_false_payload}");
        let ro_false_sig = ed25519_sign(&seed, ro_false_input.as_bytes());
        let ro_false_tok = format!("{ro_false_input}.{}", base64url_encode(&ro_false_sig));
        let ro_false_decoded = ed_verifier
            .verify_at(&ro_false_tok, 1_700_000_100)
            .expect("verify JWT with ro:false");
        assert!(!ro_false_decoded.read_only);
        assert_eq!(ro_false_decoded.impersonator, None);
    }

    #[test]
    fn jwt_claims_tenant_id_round_trips_and_legacy_tokens_default_none() {
        let base = JwtClaims {
            sub: "alice".to_owned(),
            name: Some("Alice Chen".to_owned()),
            roles: vec!["data_owner".to_owned()],
            agent_id: None,
            delegation_id: None,
            scopes: Vec::new(),
            impersonator: None,
            read_only: false,
            tenant_id: None,
            iss: Some("https://idp.portico.internal".to_owned()),
            aud: Some("portico-portal".to_owned()),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        };

        // Omitted when None
        assert!(!base.to_json().contains("\"tid\""));

        let tenanted = base.with_tenant("acme-capital");
        assert_eq!(tenanted.tenant_id.as_deref(), Some("acme-capital"));
        assert!(tenanted.to_json().contains("\"tid\":\"acme-capital\""));

        // HS256 round-trip
        let hs = JwtVerifier::new_hs256(b"tenant-hs-secret")
            .with_issuer("https://idp.portico.internal")
            .with_audience("portico-portal");
        let hs_tok = hs.mint_hs256(&tenanted);
        let hs_decoded = hs.verify_at(&hs_tok, 1_700_000_100).expect("verify HS256 tid");
        assert_eq!(hs_decoded, tenanted);
        assert_eq!(hs_decoded.tenant_id.as_deref(), Some("acme-capital"));

        // EdDSA round-trip
        let seed = JwtVerifier::ed25519_seed_from_secret(b"tenant-ed-seed");
        let ed = JwtVerifier::new_ed25519(seed)
            .with_issuer("https://idp.portico.internal")
            .with_audience("portico-portal");
        let ed_tok = ed.mint_eddsa(&tenanted).expect("mint EdDSA tid");
        let ed_decoded = ed.verify_at(&ed_tok, 1_700_000_100).expect("verify EdDSA tid");
        assert_eq!(ed_decoded, tenanted);

        // Legacy token without "tid" defaults to None
        let legacy_hdr =
            base64url_encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"portico-ed25519-v1"}"#);
        let legacy_payload = base64url_encode(
            br#"{"sub":"alice","roles":["data_owner"],"iss":"https://idp.portico.internal","aud":"portico-portal","iat":1700000000,"exp":1700003600}"#,
        );
        let signing_input = format!("{legacy_hdr}.{legacy_payload}");
        let sig = ed25519_sign(&seed, signing_input.as_bytes());
        let legacy_tok = format!("{signing_input}.{}", base64url_encode(&sig));
        let legacy_decoded = ed
            .verify_at(&legacy_tok, 1_700_000_100)
            .expect("verify legacy token without tid");
        assert_eq!(legacy_decoded.tenant_id, None);
    }

    #[test]
    fn bff_signed_context_supports_optional_tenant_with_backward_compat() {
        let signer = BffHeaderSigner::new(b"tenant-bff-secret").with_max_skew_secs(60);
        let legacy_ctx = BffSignedContext {
            method: "GET",
            path: "/fragment",
            principal: "alice",
            display_name: "Alice Chen",
            role: "data_owner",
            rls_venue: "",
            can_write: true,
            actor: "alice",
            subject: "alice",
            delegation: "",
            tenant_id: None,
        };

        // Without tenant_id: exact legacy canonical format (12 lines) and no X-Portico-Tenant header.
        let legacy_msg = legacy_ctx.canonical_message(1_700_000_000);
        assert_eq!(
            legacy_msg,
            "v1\n1700000000\nGET\n/fragment\nalice\nAlice Chen\ndata_owner\n\ntrue\nalice\nalice\n"
        );
        assert_eq!(legacy_ctx.tenant_header(), None);
        assert_eq!(signer.sign_all_headers(&legacy_ctx).len(), 2);

        // With tenant_id: appends tenant line to canonical message and emits X-Portico-Tenant header.
        let tenant_ctx = legacy_ctx.clone().with_tenant("acme-eu");
        assert_eq!(
            tenant_ctx.tenant_header(),
            Some((HEADER_BFF_TENANT, "acme-eu"))
        );
        let all_headers = signer.sign_all_headers(&tenant_ctx);
        assert_eq!(all_headers.len(), 3);
        assert_eq!(
            all_headers[2],
            (HEADER_BFF_TENANT, "acme-eu".to_owned())
        );

        let tenant_sig = signer.sign_at(&tenant_ctx, 1_700_000_000);
        let legacy_sig = signer.sign_at(&legacy_ctx, 1_700_000_000);
        assert_ne!(tenant_sig, legacy_sig);

        signer
            .verify_at(&tenant_ctx, "1700000000", &tenant_sig, 1_700_000_010)
            .expect("tenanted signature verifies");

        // Spoofing or stripping X-Portico-Tenant must fail signature verification!
        let spoofed_tenant = legacy_ctx.clone().with_tenant("other-tenant");
        assert!(matches!(
            signer.verify_at(&spoofed_tenant, "1700000000", &tenant_sig, 1_700_000_010),
            Err(TrustError::InvalidSignature { .. })
        ));
        assert!(matches!(
            signer.verify_at(&legacy_ctx, "1700000000", &tenant_sig, 1_700_000_010),
            Err(TrustError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn pkce_s256_matches_rfc_7636_test_vector_and_enforces_verifier_bounds() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        assert_eq!(compute_pkce_s256(verifier), expected_challenge);
        assert!(verify_pkce_s256(verifier, expected_challenge));
        assert!(!verify_pkce_s256(verifier, "wrong-challenge"));

        // RFC 7636 Section 4.1 length bounds: 43..=128 characters
        let too_short = "a".repeat(42);
        let too_short_challenge = compute_pkce_s256(&too_short);
        assert!(!verify_pkce_s256(&too_short, &too_short_challenge));

        let max_len = "a".repeat(128);
        let max_len_challenge = compute_pkce_s256(&max_len);
        assert!(verify_pkce_s256(&max_len, &max_len_challenge));

        let too_long = "a".repeat(129);
        let too_long_challenge = compute_pkce_s256(&too_long);
        assert!(!verify_pkce_s256(&too_long, &too_long_challenge));

        // Disallowed characters (spaces / non-unreserved) must be rejected
        let bad_chars = format!("{} space", "a".repeat(40));
        let bad_challenge = compute_pkce_s256(&bad_chars);
        assert!(!verify_pkce_s256(&bad_chars, &bad_challenge));
    }
}

/// Zero-dependency W3C Trace Context (`traceparent`) generator, parser, and child-span propagator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    trace_id: String,
    span_id: String,
    flags: u8,
}

static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);

impl TraceContext {
    /// Generates a fresh root W3C `TraceContext` (`flags = 0x01`, sampled).
    pub fn generate() -> Self {
        let digest = Self::entropy_digest();
        let trace_id = hex_encode(&digest[0..16]);
        let span_id = hex_encode(&digest[16..24]);
        Self {
            trace_id,
            span_id,
            flags: 0x01,
        }
    }

    /// Parses a W3C `traceparent` header (`00-<32 lowercase hex>-<16 lowercase hex>-<2 hex>`),
    /// rejecting all-zero trace or span IDs per the W3C Trace Context specification.
    pub fn parse_traceparent(raw: &str) -> Option<Self> {
        let parts: Vec<&str> = raw.trim().split('-').collect();
        if parts.len() != 4 {
            return None;
        }
        let (ver, tid, sid, flg) = (parts[0], parts[1], parts[2], parts[3]);
        if ver != "00" || tid.len() != 32 || sid.len() != 16 || flg.len() != 2 {
            return None;
        }
        let is_lower_hex = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !is_lower_hex(tid) || !is_lower_hex(sid) || !is_lower_hex(flg) {
            return None;
        }
        if tid.bytes().all(|b| b == b'0') || sid.bytes().all(|b| b == b'0') {
            return None;
        }
        let flags = u8::from_str_radix(flg, 16).ok()?;
        Some(Self {
            trace_id: tid.to_owned(),
            span_id: sid.to_owned(),
            flags,
        })
    }

    /// Continues an incoming W3C `traceparent` with a fresh child `span_id`, or mints a new
    /// root trace if the header is absent or malformed.
    pub fn from_header_or_new(raw: Option<&str>) -> Self {
        if let Some(parent) = raw.and_then(Self::parse_traceparent) {
            parent.child_span()
        } else {
            Self::generate()
        }
    }

    /// Derives a child span preserving `trace_id` and `flags` with a fresh 64-bit `span_id`.
    #[must_use]
    pub fn child_span(&self) -> Self {
        let digest = Self::entropy_digest();
        Self {
            trace_id: self.trace_id.clone(),
            span_id: hex_encode(&digest[0..8]),
            flags: self.flags,
        }
    }

    /// Returns the 32-character lowercase hex W3C `trace-id`.
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    /// Returns the 16-character lowercase hex W3C `span-id`.
    pub fn span_id(&self) -> &str {
        &self.span_id
    }

    /// Formats the canonical W3C `traceparent` header value (`00-<trace_id>-<span_id>-<flags>`).
    pub fn traceparent(&self) -> String {
        format!("00-{}-{}-{:02x}", self.trace_id, self.span_id, self.flags)
    }

    fn entropy_digest() -> [u8; 32] {
        let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let pid = std::process::id();
        let mut seed = [0u8; 28];
        seed[0..8].copy_from_slice(&seq.to_le_bytes());
        seed[8..24].copy_from_slice(&nanos.to_le_bytes());
        seed[24..28].copy_from_slice(&pid.to_le_bytes());
        sha256(&seed)
    }
}
