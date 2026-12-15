//! BFF proxy transport planning and zero-trust header propagation across
//! `InProcess`, `Http`, `ConnectRpc`, `Grpc`, and `ArrowFlight` slices.
//!
//! Every proxied call strips untrusted client identity/spoofing headers and
//! injects verified `X-Portico-Actor`, `X-Portico-Subject`, `X-Portico-Delegation`,
//! W3C `traceparent`, and protocol-specific framing headers over mTLS.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use portico_core::{CapabilityManifest, Principal, ServiceTransport, SliceId};

// ---------------------------------------------------------------------------
// HTTP Method & Transport Errors
// ---------------------------------------------------------------------------

/// Validated HTTP method ADT for BFF proxy route planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
    /// HTTP `PATCH`.
    Patch,
    /// HTTP `DELETE`.
    Delete,
    /// HTTP `OPTIONS`.
    Options,
    /// HTTP `HEAD`.
    Head,
}

impl HttpMethod {
    /// Returns the uppercase HTTP method token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Head => "HEAD",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = TransportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            "OPTIONS" => Ok(Self::Options),
            "HEAD" => Ok(Self::Head),
            _ => Err(TransportError::InvalidMethod {
                method: s.to_owned(),
            }),
        }
    }
}

/// Errors produced when building outbound transport headers or proxy route plans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Remote slice manifest omitted `service.upstream`.
    MissingUpstream {
        /// Slice whose manifest lacks an upstream URI.
        slice_id: SliceId,
        /// Remote transport requiring an upstream URI.
        transport: ServiceTransport,
    },
    /// Invalid or unsafe sub-path (e.g. path traversal `..` or control chars).
    InvalidSubPath {
        /// Rejected raw sub-path.
        path: String,
        /// Reason for rejection.
        reason: &'static str,
    },
    /// Invalid W3C `traceparent` header value.
    InvalidTraceparent {
        /// Rejected traceparent value.
        value: String,
    },
    /// Unrecognized HTTP method string.
    InvalidMethod {
        /// Rejected method string.
        method: String,
    },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUpstream {
                slice_id,
                transport,
            } => write!(
                f,
                "slice '{}' uses remote transport '{}' but has no configured upstream URI",
                slice_id.as_str(),
                transport.as_str()
            ),
            Self::InvalidSubPath { path, reason } => {
                write!(f, "invalid proxy sub-path '{path}': {reason}")
            }
            Self::InvalidTraceparent { value } => {
                write!(f, "invalid W3C traceparent header '{value}'")
            }
            Self::InvalidMethod { method } => write!(f, "unsupported HTTP method '{method}'"),
        }
    }
}

impl std::error::Error for TransportError {}

// ---------------------------------------------------------------------------
// Zero-Trust OutboundHeaders
// ---------------------------------------------------------------------------

/// Verified outbound header map with untrusted client identity headers stripped
/// and signed/trusted `Portico` identity, `traceparent`, and protocol headers injected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundHeaders {
    headers: BTreeMap<String, String>,
}

impl OutboundHeaders {
    /// Builds `OutboundHeaders` from a verified `Principal`, W3C `traceparent`,
    /// `ServiceTransport`, and raw incoming client headers (untrusted headers are stripped).
    pub fn build(
        transport: ServiceTransport,
        principal: &Principal,
        traceparent: &str,
        client_headers: &[(String, String)],
    ) -> Result<Self, TransportError> {
        validate_traceparent(traceparent)?;

        // 1. Copy ONLY safe client headers, stripping all untrusted identity, auth,
        //    hop-by-hop, and protocol-control headers.
        let mut headers: BTreeMap<String, String> = client_headers
            .iter()
            .filter(|(name, value)| {
                !name.is_empty()
                    && !is_stripped_client_header(name)
                    && !has_crlf(name)
                    && !has_crlf(value)
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();

        // 2. Inject trusted Portico internal identity assertions.
        headers.insert("X-Portico-Actor".to_owned(), principal.actor_id().to_owned());
        if let Some(subject) = principal.subject_id() {
            headers.insert("X-Portico-Subject".to_owned(), subject.as_str().to_owned());
        }
        if let Some(delegation) = principal.delegation_id() {
            headers.insert(
                "X-Portico-Delegation".to_owned(),
                delegation.as_str().to_owned(),
            );
        }
        headers.insert(
            "X-Portico-Principal-Kind".to_owned(),
            principal.kind_label().to_owned(),
        );
        headers.insert("traceparent".to_owned(), traceparent.to_owned());

        // 3. Inject protocol-specific framing headers.
        match transport {
            ServiceTransport::InProcess => {}
            ServiceTransport::Http => {
                headers.insert("X-Portico-Transport".to_owned(), "http".to_owned());
            }
            ServiceTransport::ConnectRpc => {
                headers.insert("Connect-Protocol-Version".to_owned(), "1".to_owned());
                headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            }
            ServiceTransport::Grpc => {
                headers.insert("content-type".to_owned(), "application/grpc".to_owned());
                headers.insert("te".to_owned(), "trailers".to_owned());
            }
            ServiceTransport::ArrowFlight => {
                headers.insert("content-type".to_owned(), "application/grpc".to_owned());
                headers.insert("te".to_owned(), "trailers".to_owned());
                headers.insert("x-portico-protocol".to_owned(), "arrow-flight".to_owned());
            }
        }

        Ok(Self { headers })
    }

    /// Convenience builder with no client pass-through headers.
    pub fn for_principal(
        transport: ServiceTransport,
        principal: &Principal,
        traceparent: &str,
    ) -> Result<Self, TransportError> {
        Self::build(transport, principal, traceparent, &[])
    }

    /// Performs a case-insensitive header lookup.
    pub fn get(&self, name: &str) -> Option<&str> {
        if let Some(val) = self.headers.get(name) {
            return Some(val.as_str());
        }
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the underlying deterministic header map.
    pub fn as_map(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Iterates over `(name, value)` header pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

fn is_stripped_client_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-portico-")
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("x-auth-")
        || matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "x-remote-user"
                | "x-real-ip"
                | "host"
                | "te"
                | "connection"
                | "transfer-encoding"
                | "content-type"
                | "connect-protocol-version"
                | "traceparent"
        )
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

fn validate_traceparent(traceparent: &str) -> Result<(), TransportError> {
    if traceparent.trim().is_empty() || has_crlf(traceparent) {
        return Err(TransportError::InvalidTraceparent {
            value: traceparent.to_owned(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ProxyDispatch & ProxyRoutePlan ADTs
// ---------------------------------------------------------------------------

/// Resolved BFF execution target for a slice request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyDispatch {
    /// Execute directly against an in-process `CapabilitySlice` inside the Portal Kernel.
    InProcess {
        /// Target registered vertical slice ID.
        slice_id: SliceId,
        /// Normalized slice-relative request path.
        path: String,
    },
    /// Forward over mTLS to a remote microservice (`Http`, `ConnectRpc`, `Grpc`, or `ArrowFlight`).
    Forward {
        /// Upstream wire protocol.
        transport: ServiceTransport,
        /// Full resolved upstream target URL.
        target_url: String,
        /// Sanitized outbound headers with `Portico` identity assertions and protocol framing.
        headers: OutboundHeaders,
        /// Whether mTLS client certificate presentation is required (always `true` for remote hops).
        require_mtls: bool,
    },
}

/// Complete BFF proxy route plan mapping `(CapabilityManifest, sub_path, method, Principal, traceparent)`
/// to an actionable `ProxyDispatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRoutePlan {
    /// Target vertical slice ID.
    pub slice_id: SliceId,
    /// HTTP method for the request.
    pub method: HttpMethod,
    /// Resolved local or remote dispatch instruction.
    pub dispatch: ProxyDispatch,
}

impl ProxyRoutePlan {
    /// Resolves a `ProxyRoutePlan` for a slice request, enforcing safe sub-path normalization,
    /// upstream presence for remote transports, header sanitization, and mTLS enforcement.
    pub fn resolve(
        manifest: &CapabilityManifest,
        sub_path: &str,
        method: HttpMethod,
        principal: &Principal,
        traceparent: &str,
        client_headers: &[(String, String)],
    ) -> Result<Self, TransportError> {
        let normalized_path = normalize_sub_path(sub_path)?;
        let dispatch = match manifest.service.transport {
            ServiceTransport::InProcess => {
                validate_traceparent(traceparent)?;
                ProxyDispatch::InProcess {
                    slice_id: manifest.id.clone(),
                    path: normalized_path,
                }
            }
            transport @ (ServiceTransport::Http
            | ServiceTransport::ConnectRpc
            | ServiceTransport::Grpc
            | ServiceTransport::ArrowFlight) => {
                let Some(upstream) = manifest.service.upstream.as_deref() else {
                    return Err(TransportError::MissingUpstream {
                        slice_id: manifest.id.clone(),
                        transport,
                    });
                };
                let target_url = format!("{}{}", upstream.trim_end_matches('/'), normalized_path);
                let headers =
                    OutboundHeaders::build(transport, principal, traceparent, client_headers)?;
                ProxyDispatch::Forward {
                    transport,
                    target_url,
                    headers,
                    require_mtls: true,
                }
            }
        };

        Ok(Self {
            slice_id: manifest.id.clone(),
            method,
            dispatch,
        })
    }
}

fn normalize_sub_path(sub_path: &str) -> Result<String, TransportError> {
    if has_crlf(sub_path) {
        return Err(TransportError::InvalidSubPath {
            path: sub_path.to_owned(),
            reason: "sub-path may not contain CR/LF or NUL bytes",
        });
    }
    let trimmed = sub_path.trim();
    let normalized = if trimmed.is_empty() {
        "/".to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };

    let path_without_query = normalized.split('?').next().unwrap_or(&normalized);
    if path_without_query
        .split('/')
        .any(|segment| segment == "..")
    {
        return Err(TransportError::InvalidSubPath {
            path: sub_path.to_owned(),
            reason: "path traversal ('..') is forbidden",
        });
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use portico_core::{
        ActionName, AgentId, AgentPolicy, DelegationId, KafkaSpec, NavigationSpec, SecuritySpec,
        ServiceSpec, SliceImpl, StorageSpec, UserId,
    };

    const TRACE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn manifest_for_transport(
        transport: ServiceTransport,
        upstream: Option<&str>,
    ) -> CapabilityManifest {
        CapabilityManifest {
            schema_version: "1.0".to_owned(),
            id: SliceId::parse("analytics").unwrap(),
            version: "1.0.0".to_owned(),
            implementation: SliceImpl::Rust,
            service: ServiceSpec {
                transport,
                upstream: upstream.map(str::to_owned),
                mount_path: "/mfe/analytics".to_owned(),
                health_path: "/healthz".to_owned(),
                route_actions: BTreeMap::new(),
            },
            storage: StorageSpec::default(),
            messaging: KafkaSpec::default(),
            security: SecuritySpec {
                cedar_policies: "./policies/analytics.cedar".to_owned(),
                namespace: "analytics".to_owned(),
                agent_policy: AgentPolicy {
                    allow_autonomous: false,
                    allow_obo: true,
                    human_approval_actions: vec![],
                },
            },
            navigation: NavigationSpec::default(),
            widgets: vec![],
            search: None,
        }
    }

    fn obo_principal() -> Principal {
        Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-1").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: DelegationId::parse("del-55").unwrap(),
            scopes: vec![ActionName::parse("Action::QueryPaged").unwrap()],
        }
    }

    #[test]
    fn resolves_in_process_dispatch_without_upstream() {
        let manifest = manifest_for_transport(ServiceTransport::InProcess, None);
        let plan = ProxyRoutePlan::resolve(
            &manifest,
            "api/summary",
            HttpMethod::Get,
            &Principal::Human(UserId::parse("alice").unwrap()),
            TRACE,
            &[],
        )
        .expect("in-process route resolves");

        assert_eq!(
            plan.dispatch,
            ProxyDispatch::InProcess {
                slice_id: SliceId::parse("analytics").unwrap(),
                path: "/api/summary".to_owned(),
            }
        );
    }

    #[test]
    fn strips_spoofed_client_headers_and_injects_protocol_headers_for_all_transports() {
        let spoofed_client_headers = vec![
            ("X-Portico-Actor".to_owned(), "evil-admin".to_owned()),
            ("x-portico-subject".to_owned(), "ceo".to_owned()),
            ("Authorization".to_owned(), "Bearer leaked".to_owned()),
            ("Cookie".to_owned(), "session=stolen".to_owned()),
            ("X-Forwarded-User".to_owned(), "root".to_owned()),
            ("Accept-Language".to_owned(), "en-US".to_owned()),
        ];
        let principal = obo_principal();

        // 1. HTTP
        let http_plan = ProxyRoutePlan::resolve(
            &manifest_for_transport(ServiceTransport::Http, Some("https://analytics.internal:8443/")),
            "/api/v1/trades?limit=50",
            HttpMethod::Get,
            &principal,
            TRACE,
            &spoofed_client_headers,
        )
        .expect("http plan");
        match http_plan.dispatch {
            ProxyDispatch::Forward {
                transport,
                target_url,
                headers,
                require_mtls,
            } => {
                assert_eq!(transport, ServiceTransport::Http);
                assert_eq!(target_url, "https://analytics.internal:8443/api/v1/trades?limit=50");
                assert!(require_mtls);
                assert_eq!(headers.get("X-Portico-Actor"), Some("copilot-1"));
                assert_eq!(headers.get("X-Portico-Subject"), Some("alice"));
                assert_eq!(headers.get("X-Portico-Delegation"), Some("del-55"));
                assert_eq!(headers.get("traceparent"), Some(TRACE));
                assert_eq!(headers.get("X-Portico-Transport"), Some("http"));
                assert_eq!(headers.get("Accept-Language"), Some("en-US"));
                assert_eq!(headers.get("Authorization"), None);
                assert_eq!(headers.get("Cookie"), None);
                assert_eq!(headers.get("X-Forwarded-User"), None);
            }
            ProxyDispatch::InProcess { .. } => panic!("expected Forward"),
        }

        // 2. ConnectRPC
        let connect_plan = ProxyRoutePlan::resolve(
            &manifest_for_transport(
                ServiceTransport::ConnectRpc,
                Some("https://analytics-rpc.internal:8080"),
            ),
            "/rpc/portico.analytics.v1.Service/Query",
            HttpMethod::Post,
            &principal,
            TRACE,
            &spoofed_client_headers,
        )
        .expect("connectrpc plan");
        if let ProxyDispatch::Forward { headers, .. } = connect_plan.dispatch {
            assert_eq!(headers.get("Connect-Protocol-Version"), Some("1"));
            assert_eq!(headers.get("Content-Type"), Some("application/json"));
            assert_eq!(headers.get("X-Portico-Actor"), Some("copilot-1"));
        } else {
            panic!("expected Forward");
        }

        // 3. gRPC
        let grpc_plan = ProxyRoutePlan::resolve(
            &manifest_for_transport(
                ServiceTransport::Grpc,
                Some("https://analytics-grpc.internal:50051"),
            ),
            "/portico.analytics.v1.Service/Stream",
            HttpMethod::Post,
            &principal,
            TRACE,
            &spoofed_client_headers,
        )
        .expect("grpc plan");
        if let ProxyDispatch::Forward { headers, .. } = grpc_plan.dispatch {
            assert_eq!(headers.get("content-type"), Some("application/grpc"));
            assert_eq!(headers.get("te"), Some("trailers"));
            assert_eq!(headers.get("X-Portico-Delegation"), Some("del-55"));
        } else {
            panic!("expected Forward");
        }

        // 4. ArrowFlight
        let flight_plan = ProxyRoutePlan::resolve(
            &manifest_for_transport(
                ServiceTransport::ArrowFlight,
                Some("https://analytics-flight.internal:8815"),
            ),
            "/arrow.flight.protocol.FlightService/DoGet",
            HttpMethod::Post,
            &principal,
            TRACE,
            &spoofed_client_headers,
        )
        .expect("arrow flight plan");
        if let ProxyDispatch::Forward {
            transport,
            headers,
            require_mtls,
            ..
        } = flight_plan.dispatch
        {
            assert_eq!(transport, ServiceTransport::ArrowFlight);
            assert!(require_mtls);
            assert_eq!(headers.get("content-type"), Some("application/grpc"));
            assert_eq!(headers.get("te"), Some("trailers"));
            assert_eq!(headers.get("x-portico-protocol"), Some("arrow-flight"));
            assert_eq!(headers.get("X-Portico-Subject"), Some("alice"));
        } else {
            panic!("expected Forward");
        }
    }

    #[test]
    fn rejects_path_traversal_and_missing_upstream() {
        let missing_upstream = manifest_for_transport(ServiceTransport::Grpc, None);
        let err = ProxyRoutePlan::resolve(
            &missing_upstream,
            "/rpc/test",
            HttpMethod::Post,
            &obo_principal(),
            TRACE,
            &[],
        )
        .expect_err("missing upstream must fail");
        assert!(matches!(err, TransportError::MissingUpstream { .. }));

        let valid_manifest =
            manifest_for_transport(ServiceTransport::Http, Some("https://analytics.internal"));
        let traversal = ProxyRoutePlan::resolve(
            &valid_manifest,
            "/api/../../portico_kernel/secret",
            HttpMethod::Get,
            &obo_principal(),
            TRACE,
            &[],
        )
        .expect_err("path traversal must fail");
        assert!(matches!(traversal, TransportError::InvalidSubPath { .. }));
    }
}
