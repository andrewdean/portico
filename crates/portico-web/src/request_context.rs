//! Type-driven request authentication, tenant binding, and portal URL construction.
//!
//! Enforces a single, compile-time-checked lifecycle across every HTML page and JSON API
//! handler in `portico-web` and downstream portal applications:
//!
//! ```text
//! RequestContext<Unverified>
//!   ├── verify_strict(&PortalState)   -> Result<RequestContext<Authenticated>, TrustError>
//!   └── verify_for_page(&PortalState) -> RequestContext<Authenticated>
//!         └── require_writable()      -> Result<RequestContext<Writable>, ReadOnlySessionError>
//! ```
//!
//! Because both SSR pages (`verify_for_page`) and API endpoints (`verify_strict`) execute
//! the **same** credential and tenant precedence pipeline, a page and the API calls it
//! issues can never silently disagree on principal or tenant.

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use portico_kernel::{JwtVerifier, TrustError};

use crate::handlers::{PortalState, extract_cookie, percent_encode_query};
use crate::principal::ResolvedPrincipal;

/// Canonical default tenant slug used when no tenant override is specified.
pub const DEFAULT_TENANT: &str = "production";

// ---------------------------------------------------------------------------
// Validated Newtypes & ADTs ("Parse, Don't Validate")
// ---------------------------------------------------------------------------

/// Validation error returned when parsing a [`TenantId`] strictly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantIdError {
    Empty,
    TooLong { len: usize, max: usize },
    InvalidCharacters(String),
}

impl fmt::Display for TenantIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "tenant id cannot be empty"),
            Self::TooLong { len, max } => {
                write!(f, "tenant id length {len} exceeds maximum {max}")
            }
            Self::InvalidCharacters(raw) => {
                write!(
                    f,
                    "tenant id '{raw}' must contain only ASCII alphanumeric, '-', or '_' characters"
                )
            }
        }
    }
}

impl std::error::Error for TenantIdError {}

/// Validated, normalized lowercase ASCII tenant identifier (`"production"` by default).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantId(String);

impl TenantId {
    /// Returns the default `"production"` tenant identifier.
    #[must_use]
    pub fn production() -> Self {
        Self(DEFAULT_TENANT.to_owned())
    }

    /// Strictly parses and normalizes a tenant identifier at trust boundaries.
    pub fn parse(raw: &str) -> Result<Self, TenantIdError> {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err(TenantIdError::Empty);
        }
        if trimmed.len() > crate::constants::MAX_RUNTIME_SLUG_LEN {
            return Err(TenantIdError::TooLong {
                len: trimmed.len(),
                max: crate::constants::MAX_RUNTIME_SLUG_LEN,
            });
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(TenantIdError::InvalidCharacters(raw.to_owned()));
        }
        Ok(Self(trimmed))
    }

    /// Lossily normalizes an untrusted optional tenant string into a valid [`TenantId`],
    /// falling back to [`DEFAULT_TENANT`] when absent or empty after sanitization.
    #[must_use]
    pub fn normalize(raw: Option<&str>) -> Self {
        let cleaned: String = raw
            .unwrap_or(DEFAULT_TENANT)
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(crate::constants::MAX_RUNTIME_SLUG_LEN)
            .collect();
        if cleaned.is_empty() {
            Self::production()
        } else {
            Self(cleaned)
        }
    }

    /// Returns the validated tenant slug as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when this tenant is the default `"production"` tenant.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.0 == DEFAULT_TENANT
    }

    /// Consumes the newtype and returns the inner owned `String`.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl Default for TenantId {
    fn default() -> Self {
        Self::production()
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for TenantId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for TenantId {
    type Err = TenantIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for TenantId {
    type Error = TenantIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl PartialEq<str> for TenantId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for TenantId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Algebraic Data Type representing how a caller's identity was established.
///
/// Makes illegal combinations (such as an impersonation session without an impersonator
/// identity) unrepresentable in the type system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOrigin {
    /// Verified `Authorization: Bearer <jwt>` token.
    JwtBearer,
    /// Verified non-impersonation `HttpOnly` `portico_session` cookie.
    CookieSession,
    /// Verified read-only `portico_session` impersonation cookie.
    Impersonation { impersonator: String },
    /// Development `?principal=` query switcher (`!require_jwt` only).
    DevSwitcher,
    /// Anonymous fallback when neither JWT nor dev principals are configured.
    DefaultFallback,
}

impl AuthOrigin {
    /// Canonical string label emitted in `<html data-auth-source="...">` and audit logs.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::JwtBearer => "jwt-bearer",
            Self::CookieSession => "cookie-session",
            Self::Impersonation { .. } => "impersonation",
            Self::DevSwitcher => "dev-switcher",
            Self::DefaultFallback => "default-fallback",
        }
    }

    /// Returns the authentic impersonator identity when this session is an impersonation.
    #[must_use]
    pub fn impersonator(&self) -> Option<&str> {
        match self {
            Self::Impersonation { impersonator } => Some(impersonator.as_str()),
            _ => None,
        }
    }

    /// Returns `true` if this origin enforces read-only mode.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        matches!(self, Self::Impersonation { .. })
    }
}

/// Validated portal navigation href carrying the caller's principal and active tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalHref(String);

impl PortalHref {
    /// Builds a portal link preserving `principal` and (when non-default) `tenant`.
    #[must_use]
    pub fn new(route: &str, principal_slug: &str, tenant: &TenantId) -> Self {
        Self::with_params(route, principal_slug, tenant, &[])
    }

    /// Builds a portal link from an already-resolved [`ResolvedPrincipal`].
    #[must_use]
    pub fn for_resolved(resolved: &ResolvedPrincipal, route: &str) -> Self {
        let tenant = TenantId::normalize(Some(&resolved.tenant_id));
        Self::new(route, &resolved.principal_slug, &tenant)
    }

    /// Builds a portal link with extra query parameters, preserving `principal` and
    /// non-default `tenant` without duplicating existing query keys.
    #[must_use]
    pub fn with_params(
        route: &str,
        principal_slug: &str,
        tenant: &TenantId,
        extra: &[(&str, &str)],
    ) -> Self {
        let (path_and_query, fragment) = route
            .split_once('#')
            .map_or((route, None), |(left, right)| (left, Some(right)));
        let (base_path, existing_query) = path_and_query
            .split_once('?')
            .map_or((path_and_query, ""), |(p, q)| (p, q));

        let mut pairs: Vec<(String, String)> = existing_query
            .split('&')
            .filter(|part| !part.is_empty())
            .map(|part| match part.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.to_owned()),
                None => (part.to_owned(), String::new()),
            })
            .collect();

        let has_key = |items: &[(String, String)], key: &str| {
            items.iter().any(|(existing_k, _)| existing_k == key)
        };

        if !principal_slug.trim().is_empty() && !has_key(&pairs, "principal") {
            pairs.push((
                "principal".to_owned(),
                percent_encode_query(principal_slug.trim()),
            ));
        }

        if !tenant.is_default() && !has_key(&pairs, "tenant") {
            pairs.push(("tenant".to_owned(), percent_encode_query(tenant.as_str())));
        }

        for &(k, v) in extra {
            if k.trim().is_empty() || v.trim().is_empty() {
                continue;
            }
            if let Some((_, existing_val)) = pairs.iter_mut().find(|(ek, _)| ek == k) {
                *existing_val = percent_encode_query(v);
            } else {
                pairs.push((k.to_owned(), percent_encode_query(v)));
            }
        }

        let query_joined = pairs
            .into_iter()
            .map(|(k, v)| if v.is_empty() { k } else { format!("{k}={v}") })
            .collect::<Vec<_>>()
            .join("&");

        let mut href = if query_joined.is_empty() {
            base_path.to_owned()
        } else {
            format!("{base_path}?{query_joined}")
        };
        if let Some(frag) = fragment {
            href.push('#');
            href.push_str(frag);
        }
        Self(href)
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

impl fmt::Display for PortalHref {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PortalHref {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Typestate Markers & Sealed Trait
// ---------------------------------------------------------------------------

/// Raw HTTP credentials extracted from headers/query params, not yet verified.
pub struct Unverified;

/// Verified identity and tenant context (eligible for reads, SSR rendering, and link building).
pub struct Authenticated;

/// Verified identity guaranteed NOT to be in a read-only impersonation session (eligible for writes).
pub struct Writable;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Authenticated {}
    impl Sealed for super::Writable {}
}

/// Marker trait for verified request context states (`Authenticated` and `Writable`).
pub trait VerifiedState: sealed::Sealed {}
impl VerifiedState for Authenticated {}
impl VerifiedState for Writable {}

/// Error returned when a read-only impersonation session attempts to transition into [`Writable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOnlySessionError {
    pub impersonator: Option<String>,
    pub target_slug: String,
    pub reason: String,
}

impl fmt::Display for ReadOnlySessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for ReadOnlySessionError {}

impl ReadOnlySessionError {
    /// Converts this error into the standard `403 ERR_IMPERSONATION_READ_ONLY` JSON response.
    #[must_use]
    pub fn into_http_response(self) -> Response {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ERR_IMPERSONATION_READ_ONLY",
                "error": self.reason,
                "impersonator": self.impersonator,
                "target": self.target_slug,
            })),
        )
            .into_response()
    }
}

// ---------------------------------------------------------------------------
// Typestate RequestContext<State>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RawCredentials {
    bearer_header: Option<Result<String, TrustError>>,
    session_cookie: Option<String>,
    query_principal: Option<String>,
    header_tenant: Option<String>,
    query_tenant: Option<String>,
    cookie_tenant: Option<String>,
}

impl RawCredentials {
    fn resolve_tenant(&self, jwt_tid: Option<&str>) -> TenantId {
        let candidate = jwt_tid
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(self.header_tenant.as_deref())
            .or(self.query_tenant.as_deref())
            .or(self.cookie_tenant.as_deref());
        TenantId::normalize(candidate)
    }
}

#[derive(Debug, Clone)]
struct VerifiedData {
    resolved: ResolvedPrincipal,
    tenant: TenantId,
    origin: AuthOrigin,
}

/// Type-safe HTTP request context advancing through `Unverified -> Authenticated -> Writable`.
#[derive(Debug, Clone)]
pub struct RequestContext<State> {
    raw: Option<RawCredentials>,
    verified: Option<VerifiedData>,
    _state: PhantomData<State>,
}

impl RequestContext<Unverified> {
    /// Parses raw authentication and tenant signals from incoming HTTP headers and query parameters.
    #[must_use]
    pub fn from_http(
        headers: &HeaderMap,
        query_principal: Option<&str>,
        query_tenant: Option<&str>,
    ) -> Self {
        let bearer_header = headers.get(header::AUTHORIZATION).map(|val| {
            val.to_str()
                .map_err(|_| TrustError::MalformedJwt {
                    reason: "Authorization header is not valid UTF-8".to_owned(),
                })
                .and_then(|s| {
                    JwtVerifier::extract_bearer(s)
                        .map(str::to_owned)
                        .ok_or_else(|| TrustError::MalformedJwt {
                            reason: "Authorization header must use 'Bearer <jwt>' scheme"
                                .to_owned(),
                        })
                })
        });

        let session_cookie = extract_cookie(headers, "portico_session");
        let header_tenant = headers
            .get("x-portico-tenant")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let query_tenant_clean = query_tenant
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let cookie_tenant = extract_cookie(headers, "portico_tenant")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let query_principal_clean = query_principal
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Self {
            raw: Some(RawCredentials {
                bearer_header,
                session_cookie,
                query_principal: query_principal_clean,
                header_tenant,
                query_tenant: query_tenant_clean,
                cookie_tenant,
            }),
            verified: None,
            _state: PhantomData,
        }
    }

    /// Strict verification for API endpoints. Fails closed with [`TrustError`] on invalid
    /// bearer/cookie JWTs or missing credentials when `PORTICO_REQUIRE_JWT=1`.
    pub fn verify_strict(
        self,
        state: &PortalState,
    ) -> Result<RequestContext<Authenticated>, TrustError> {
        let raw = self
            .raw
            .expect("Unverified RequestContext always holds RawCredentials");
        let verified = resolve_verified_identity(&raw, state)?;
        Ok(RequestContext {
            raw: None,
            verified: Some(verified),
            _state: PhantomData,
        })
    }

    /// Page verification for HTML SSR routes. Executes the exact same precedence rules as
    /// [`Self::verify_strict`], falling back to the dev principal only when strict verification
    /// fails on a browser page navigation.
    #[must_use]
    pub fn verify_for_page(self, state: &PortalState) -> RequestContext<Authenticated> {
        let raw = self
            .raw
            .expect("Unverified RequestContext always holds RawCredentials");
        let verified = resolve_verified_identity(&raw, state).unwrap_or_else(|_| {
            let tenant = raw.resolve_tenant(None);
            let mut resolved = state.resolve_dev_principal(raw.query_principal.as_deref());
            let origin = origin_from_resolved(&resolved);
            tenant.as_str().clone_into(&mut resolved.tenant_id);
            VerifiedData {
                resolved,
                tenant,
                origin,
            }
        });
        RequestContext {
            raw: None,
            verified: Some(verified),
            _state: PhantomData,
        }
    }
}

/// Single canonical principal + tenant precedence engine shared by EVERY SSR page and API handler.
///
/// Precedence order:
/// 1. `Authorization: Bearer <jwt>` (always authoritative).
/// 2. `Cookie: portico_session=<jwt>` when impersonating (always authoritative; cannot escape
///    read-only impersonation via `?principal=`).
/// 3. In dev mode (`!require_jwt`), an explicit `?principal=` query param overrides a stale
///    non-impersonation `portico_session` cookie so SSR pages and API calls never disagree.
/// 4. Valid `Cookie: portico_session=<jwt>` (`cookie-session`).
/// 5. Dev default principal when `!require_jwt`, otherwise fail-closed `MissingHeader`.
fn resolve_verified_identity(
    raw: &RawCredentials,
    state: &PortalState,
) -> Result<VerifiedData, TrustError> {
    if let Some(bearer_res) = raw.bearer_header.as_ref() {
        let token = bearer_res.as_ref().map_err(Clone::clone)?;
        let claims = state.verify_jwt_token(token)?;
        let mut resolved = state.apply_taxonomy_scope(ResolvedPrincipal::from_jwt_claims(&claims)?);
        let tenant = raw.resolve_tenant(claims.tenant_id.as_deref());
        tenant.as_str().clone_into(&mut resolved.tenant_id);
        let origin = claims.impersonator.clone().map_or(
            AuthOrigin::JwtBearer,
            |impersonator| AuthOrigin::Impersonation { impersonator },
        );
        return Ok(VerifiedData {
            resolved,
            tenant,
            origin,
        });
    }

    if let Some(cookie_jwt) = raw.session_cookie.as_deref() {
        match state.verify_jwt_token(cookie_jwt) {
            Ok(claims) => {
                let must_honor_cookie = claims.impersonator.is_some()
                    || state.require_jwt()
                    || raw.query_principal.is_none();
                if must_honor_cookie {
                    let mut resolved =
                        state.apply_taxonomy_scope(ResolvedPrincipal::from_jwt_claims(&claims)?);
                    let origin = if let Some(impersonator) = claims.impersonator.clone() {
                        AuthOrigin::Impersonation { impersonator }
                    } else {
                        resolved.auth_source = AuthOrigin::CookieSession.as_str();
                        AuthOrigin::CookieSession
                    };
                    let tenant = raw.resolve_tenant(claims.tenant_id.as_deref());
                    tenant.as_str().clone_into(&mut resolved.tenant_id);
                    return Ok(VerifiedData {
                        resolved,
                        tenant,
                        origin,
                    });
                }
                return Ok(build_dev_verified(raw, state));
            }
            Err(err) => {
                if state.require_jwt() || raw.query_principal.is_none() {
                    return Err(err);
                }
                return Ok(build_dev_verified(raw, state));
            }
        }
    }

    if state.require_jwt() {
        return Err(TrustError::MissingHeader {
            header: "Authorization",
        });
    }

    Ok(build_dev_verified(raw, state))
}

fn build_dev_verified(raw: &RawCredentials, state: &PortalState) -> VerifiedData {
    let mut resolved = state.resolve_dev_principal(raw.query_principal.as_deref());
    let tenant = raw.resolve_tenant(None);
    tenant.as_str().clone_into(&mut resolved.tenant_id);
    let origin = origin_from_resolved(&resolved);
    VerifiedData {
        resolved,
        tenant,
        origin,
    }
}

fn origin_from_resolved(resolved: &ResolvedPrincipal) -> AuthOrigin {
    if let Some(ref imp) = resolved.impersonator {
        AuthOrigin::Impersonation {
            impersonator: imp.clone(),
        }
    } else if resolved.auth_source == AuthOrigin::DefaultFallback.as_str() {
        AuthOrigin::DefaultFallback
    } else {
        AuthOrigin::DevSwitcher
    }
}

impl<S: VerifiedState> RequestContext<S> {
    fn data(&self) -> &VerifiedData {
        self.verified
            .as_ref()
            .expect("Verified RequestContext always holds VerifiedData")
    }

    /// Borrow the resolved principal bound to this verified request context.
    #[must_use]
    pub fn resolved(&self) -> &ResolvedPrincipal {
        &self.data().resolved
    }

    /// Consumes the context and returns the underlying [`ResolvedPrincipal`].
    #[must_use]
    pub fn into_resolved(self) -> ResolvedPrincipal {
        self.verified
            .expect("Verified RequestContext always holds VerifiedData")
            .resolved
    }

    /// Borrow the validated [`TenantId`] bound to this request.
    #[must_use]
    pub fn tenant(&self) -> &TenantId {
        &self.data().tenant
    }

    /// Borrow the [`AuthOrigin`] describing how this caller was authenticated.
    #[must_use]
    pub fn origin(&self) -> &AuthOrigin {
        &self.data().origin
    }

    /// Returns the caller's principal slug (e.g. `"alice"`).
    #[must_use]
    pub fn principal_slug(&self) -> &str {
        self.data().resolved.principal_slug.as_str()
    }

    /// Returns `true` when mutations are forbidden (e.g. read-only impersonation).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.data().resolved.read_only || self.data().origin.is_read_only()
    }

    /// Builds a tenant- and principal-preserving [`PortalHref`] for navigation links.
    #[must_use]
    pub fn href(&self, route: &str) -> PortalHref {
        let d = self.data();
        PortalHref::new(route, &d.resolved.principal_slug, &d.tenant)
    }

    /// Builds a tenant- and principal-preserving [`PortalHref`] with additional query parameters.
    #[must_use]
    pub fn href_with_params(&self, route: &str, params: &[(&str, &str)]) -> PortalHref {
        let d = self.data();
        PortalHref::with_params(route, &d.resolved.principal_slug, &d.tenant, params)
    }
}

impl RequestContext<Authenticated> {
    /// Transitions `Authenticated -> Writable`, failing closed with [`ReadOnlySessionError`]
    /// if the caller is in a read-only impersonation session.
    pub fn require_writable(self) -> Result<RequestContext<Writable>, ReadOnlySessionError> {
        if self.is_read_only() {
            let d = self.data();
            let impersonator = d
                .origin
                .impersonator()
                .map(str::to_owned)
                .or_else(|| d.resolved.impersonator.clone());
            let target_slug = d.resolved.principal_slug.clone();
            let reason = match impersonator.as_deref() {
                Some(imp) => format!(
                    "read-only impersonation active ({imp} viewing as {target_slug}): mutations are disabled"
                ),
                None => format!(
                    "read-only session active for {target_slug}: mutations are disabled"
                ),
            };
            return Err(ReadOnlySessionError {
                impersonator,
                target_slug,
                reason,
            });
        }
        Ok(RequestContext {
            raw: None,
            verified: self.verified,
            _state: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_id_parse_and_normalize_enforce_invariants() {
        assert_eq!(TenantId::production().as_str(), "production");
        assert!(TenantId::production().is_default());

        let meridian = TenantId::parse("  Meridian_Prime-01 ").expect("valid tenant");
        assert_eq!(meridian.as_str(), "meridian_prime-01");
        assert!(!meridian.is_default());

        assert_eq!(TenantId::parse("   "), Err(TenantIdError::Empty));
        assert!(matches!(
            TenantId::parse("bad/tenant"),
            Err(TenantIdError::InvalidCharacters(_))
        ));
        assert!(matches!(
            TenantId::parse(&"a".repeat(crate::constants::MAX_RUNTIME_SLUG_LEN + 1)),
            Err(TenantIdError::TooLong { .. })
        ));

        assert_eq!(TenantId::normalize(None).as_str(), "production");
        assert_eq!(TenantId::normalize(Some("!!!")).as_str(), "production");
        assert_eq!(TenantId::normalize(Some("Meridian!")).as_str(), "meridian");
    }

    #[test]
    fn portal_href_preserves_principal_tenant_extra_params_and_fragment() {
        let prod = TenantId::production();
        let meridian = TenantId::parse("meridian").expect("valid");

        assert_eq!(
            PortalHref::new("/workflows/wf-1", "alice", &prod).as_str(),
            "/workflows/wf-1?principal=alice"
        );
        assert_eq!(
            PortalHref::new("/workflows/wf-1", "alice", &meridian).as_str(),
            "/workflows/wf-1?principal=alice&tenant=meridian"
        );
        assert_eq!(
            PortalHref::with_params(
                "/catalog/am.positions#schema",
                "alice",
                &meridian,
                &[("tab", "schema")],
            )
            .as_str(),
            "/catalog/am.positions?principal=alice&tenant=meridian&tab=schema#schema"
        );
        // Existing query keys are preserved without duplication.
        assert_eq!(
            PortalHref::new("/workflows?principal=bob&tenant=sandbox", "alice", &meridian).as_str(),
            "/workflows?principal=bob&tenant=sandbox"
        );
    }

    #[test]
    fn auth_origin_makes_impersonation_read_only_invariant() {
        assert!(!AuthOrigin::JwtBearer.is_read_only());
        assert!(!AuthOrigin::CookieSession.is_read_only());
        assert!(!AuthOrigin::DevSwitcher.is_read_only());
        let imp = AuthOrigin::Impersonation {
            impersonator: "carol".to_owned(),
        };
        assert!(imp.is_read_only());
        assert_eq!(imp.impersonator(), Some("carol"));
        assert_eq!(imp.as_str(), "impersonation");
    }
}
