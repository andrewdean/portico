//! Axum-compatible BFF HMAC-SHA-256 request verification helper for remote Rust vertical slices.
//!
//! Verifies `X-Portico-Timestamp` and `X-Portico-Signature` against the canonical `BffSignedContext`
//! headers injected by the `Portico` BFF proxy, including optional multi-tenant `X-Portico-Tenant` binding.

use axum::http::HeaderMap;
use portico_kernel::{
    BffHeaderSigner, BffSignedContext, HEADER_BFF_SIGNATURE, HEADER_BFF_TENANT,
    HEADER_BFF_TIMESTAMP,
};

const HEADER_PRINCIPAL: &str = "x-portico-principal";
const HEADER_DISPLAY_NAME: &str = "x-portico-display-name";
const HEADER_ROLE: &str = "x-portico-role";
const HEADER_RLS_VENUE: &str = "x-portico-rls-venue";
const HEADER_CAN_WRITE: &str = "x-portico-can-write";
const HEADER_ACTOR: &str = "x-portico-actor";
const HEADER_SUBJECT: &str = "x-portico-subject";
const HEADER_DELEGATION: &str = "x-portico-delegation";

/// Cryptographically verified BFF identity context extracted from signed `X-Portico-*` HTTP headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBffIdentity {
    /// Authenticated principal identifier (`X-Portico-Principal`).
    pub principal: String,
    /// Human-readable display name (`X-Portico-Display-Name`).
    pub display_name: String,
    /// Effective Cedar role name (`X-Portico-Role`).
    pub role: String,
    /// Row-level security venue predicate (`X-Portico-Rls-Venue`), empty when unfiltered.
    pub rls_venue: String,
    /// Whether the principal holds write authorization (`X-Portico-Can-Write`).
    pub can_write: bool,
    /// Acting identity (`X-Portico-Actor`), e.g. human user or AI agent ID.
    pub actor: String,
    /// Delegating human subject (`X-Portico-Subject`) when acting On-Behalf-Of, empty otherwise.
    pub subject: String,
    /// Active delegation identifier (`X-Portico-Delegation`) when acting On-Behalf-Of, empty otherwise.
    pub delegation: String,
    /// Optional multi-tenant identifier (`X-Portico-Tenant`), `None` when absent or blank.
    pub tenant_id: Option<String>,
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map_or("", str::trim)
}

/// Verifies BFF-signed `X-Portico-*` headers on an incoming Axum request using `signer` and returns
/// the parsed [`VerifiedBffIdentity`].
///
/// Supports optional `X-Portico-Tenant` headers seamlessly to match [`BffSignedContext`] in
/// `portico-kernel`: when `X-Portico-Tenant` is present and non-empty, it is bound into the verified
/// canonical HMAC payload and returned as `Some(tenant_id)`; otherwise `tenant_id` is `None`.
///
/// # Errors
///
/// Returns an error message when `X-Portico-Timestamp` or `X-Portico-Signature` is missing, malformed,
/// outside the signer's replay window, or fails constant-time HMAC-SHA-256 verification.
pub fn verify_bff_hmac_headers(
    signer: &BffHeaderSigner,
    method: &str,
    path: &str,
    headers: &HeaderMap,
) -> Result<VerifiedBffIdentity, String> {
    let principal = header_str(headers, HEADER_PRINCIPAL);
    let display_name = header_str(headers, HEADER_DISPLAY_NAME);
    let role = header_str(headers, HEADER_ROLE);
    let rls_venue = header_str(headers, HEADER_RLS_VENUE);
    let can_write = header_str(headers, HEADER_CAN_WRITE).eq_ignore_ascii_case("true");
    let actor = header_str(headers, HEADER_ACTOR);
    let subject = header_str(headers, HEADER_SUBJECT);
    let delegation = header_str(headers, HEADER_DELEGATION);
    let tenant_raw = header_str(headers, HEADER_BFF_TENANT);
    let tenant_id = (!tenant_raw.is_empty()).then(|| tenant_raw.to_owned());

    let ctx = BffSignedContext {
        method,
        path,
        principal,
        display_name,
        role,
        rls_venue,
        can_write,
        actor,
        subject,
        delegation,
        tenant_id: tenant_id.clone(),
    };

    signer
        .verify(
            &ctx,
            header_str(headers, HEADER_BFF_TIMESTAMP),
            header_str(headers, HEADER_BFF_SIGNATURE),
        )
        .map_err(|err| err.to_string())?;

    Ok(VerifiedBffIdentity {
        principal: principal.to_owned(),
        display_name: display_name.to_owned(),
        role: role.to_owned(),
        rls_venue: rls_venue.to_owned(),
        can_write,
        actor: actor.to_owned(),
        subject: subject.to_owned(),
        delegation: delegation.to_owned(),
        tenant_id,
    })
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use portico_kernel::{
        BffHeaderSigner, BffSignedContext, HEADER_BFF_SIGNATURE, HEADER_BFF_TENANT,
        HEADER_BFF_TIMESTAMP,
    };

    use super::{VerifiedBffIdentity, verify_bff_hmac_headers};

    fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) {
        let header_name = HeaderName::from_bytes(name.as_bytes()).expect("valid header name");
        let header_value = HeaderValue::from_str(value).expect("valid header value");
        headers.insert(header_name, header_value);
    }

    fn build_signed_headers(signer: &BffHeaderSigner, ctx: &BffSignedContext<'_>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        insert_header(&mut headers, "x-portico-principal", ctx.principal);
        insert_header(&mut headers, "x-portico-display-name", ctx.display_name);
        insert_header(&mut headers, "x-portico-role", ctx.role);
        insert_header(&mut headers, "x-portico-rls-venue", ctx.rls_venue);
        insert_header(
            &mut headers,
            "x-portico-can-write",
            if ctx.can_write { "true" } else { "false" },
        );
        insert_header(&mut headers, "x-portico-actor", ctx.actor);
        insert_header(&mut headers, "x-portico-subject", ctx.subject);
        insert_header(&mut headers, "x-portico-delegation", ctx.delegation);
        for (name, value) in signer.sign_all_headers(ctx) {
            insert_header(&mut headers, name, &value);
        }
        headers
    }

    fn base_context<'a>(method: &'a str, path: &'a str) -> BffSignedContext<'a> {
        BffSignedContext {
            method,
            path,
            principal: "agent:copilot-1",
            display_name: "Portal Copilot",
            role: "desk_trader",
            rls_venue: "XNAS",
            can_write: true,
            actor: "agent:copilot-1",
            subject: "user:operator",
            delegation: "del-42",
            tenant_id: None,
        }
    }

    #[test]
    fn verifies_valid_signed_headers_without_tenant() {
        let signer = BffHeaderSigner::new(b"test-shared-secret");
        let ctx = base_context("POST", "/internal/revocations/del-42");
        let headers = build_signed_headers(&signer, &ctx);

        let verified = verify_bff_hmac_headers(&signer, "POST", "/internal/revocations/del-42", &headers)
            .expect("valid signature without tenant should verify");

        assert_eq!(
            verified,
            VerifiedBffIdentity {
                principal: "agent:copilot-1".to_owned(),
                display_name: "Portal Copilot".to_owned(),
                role: "desk_trader".to_owned(),
                rls_venue: "XNAS".to_owned(),
                can_write: true,
                actor: "agent:copilot-1".to_owned(),
                subject: "user:operator".to_owned(),
                delegation: "del-42".to_owned(),
                tenant_id: None,
            }
        );
    }

    #[test]
    fn verifies_valid_signed_headers_with_tenant() {
        let signer = BffHeaderSigner::new(b"test-shared-secret");
        let ctx = base_context("GET", "/api/trades").with_tenant("tenant-acme-eu");
        let headers = build_signed_headers(&signer, &ctx);

        let verified = verify_bff_hmac_headers(&signer, "GET", "/api/trades", &headers)
            .expect("valid signature with tenant should verify");

        assert_eq!(verified.tenant_id.as_deref(), Some("tenant-acme-eu"));
        assert_eq!(verified.principal, "agent:copilot-1");
        assert!(verified.can_write);
    }

    #[test]
    fn rejects_tampered_identity_or_tenant_headers() {
        let signer = BffHeaderSigner::new(b"test-shared-secret");
        let ctx = base_context("POST", "/api/orders").with_tenant("tenant-acme-eu");
        let base = build_signed_headers(&signer, &ctx);

        // Tamper role
        let mut tampered_role = base.clone();
        insert_header(&mut tampered_role, "x-portico-role", "super_admin");
        assert!(
            verify_bff_hmac_headers(&signer, "POST", "/api/orders", &tampered_role).is_err(),
            "tampered role must be rejected"
        );

        // Tamper tenant
        let mut tampered_tenant = base.clone();
        insert_header(&mut tampered_tenant, HEADER_BFF_TENANT, "tenant-other");
        assert!(
            verify_bff_hmac_headers(&signer, "POST", "/api/orders", &tampered_tenant).is_err(),
            "tampered tenant must be rejected"
        );

        // Strip tenant that was part of signature
        let mut stripped_tenant = base.clone();
        stripped_tenant.remove(HEADER_BFF_TENANT);
        assert!(
            verify_bff_hmac_headers(&signer, "POST", "/api/orders", &stripped_tenant).is_err(),
            "stripped signed tenant must be rejected"
        );

        // Tamper method/path binding
        assert!(
            verify_bff_hmac_headers(&signer, "DELETE", "/api/orders", &base).is_err(),
            "mismatched HTTP method must be rejected"
        );
        assert!(
            verify_bff_hmac_headers(&signer, "POST", "/api/other", &base).is_err(),
            "mismatched request path must be rejected"
        );
    }

    #[test]
    fn rejects_missing_timestamp_or_signature_headers() {
        let signer = BffHeaderSigner::new(b"test-shared-secret");
        let ctx = base_context("GET", "/fragment");
        let base = build_signed_headers(&signer, &ctx);

        let mut missing_sig = base.clone();
        missing_sig.remove(HEADER_BFF_SIGNATURE);
        let sig_err = verify_bff_hmac_headers(&signer, "GET", "/fragment", &missing_sig)
            .expect_err("missing signature must fail");
        assert!(
            sig_err.contains(HEADER_BFF_SIGNATURE),
            "unexpected error: {sig_err}"
        );

        let mut missing_ts = base;
        missing_ts.remove(HEADER_BFF_TIMESTAMP);
        let ts_err = verify_bff_hmac_headers(&signer, "GET", "/fragment", &missing_ts)
            .expect_err("missing timestamp must fail");
        assert!(
            ts_err.contains(HEADER_BFF_TIMESTAMP),
            "unexpected error: {ts_err}"
        );

        let empty = HeaderMap::new();
        assert!(verify_bff_hmac_headers(&signer, "GET", "/fragment", &empty).is_err());
    }
}
