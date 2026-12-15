//! Manifest-driven generic Axum BFF reverse proxy (`/mfe/{slice_id}/{*tail}`) and SSR fragment fetcher.
//!
//! Any remote vertical slice declared in `portico-slice.json` (`service.transport != "in-process"`
//! with `service.upstream`) is proxied automatically with zero per-slice Rust routes:
//! - Resolves the slice manifest from `PlatformKernel` by `slice_id`
//! - Derives the Cedar view & mutation actions from `manifest.resolve_route_action(method, sub_path)`
//! - Enforces Cedar RBAC, RLS (`venue == ...`), AI Agent OBO intersection, and instant revocation
//! - Strips spoofed client identity headers and validates sub-paths via `ProxyRoutePlan::resolve`
//! - Preserves all query parameters verbatim across `GET`/`POST`/`PUT`/`PATCH`/`DELETE`
//! - Automatically streams Datastar `portico-patch-elements` SSE when `tail == "sse"` or
//!   `Accept: text/event-stream`, with live mid-stream OBO revocation termination
//! - Records an immutable `AuditRecord` and broadcasts `PortalSseEvent::AuditUpdated` on 2xx mutations

use std::convert::Infallible;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use portico_core::{
    ActionName, AuditDecision, AuthPipeline, CapError, CapabilityManifest, DatasetId, RlsPredicate,
    ServiceTransport, WidgetRuntime,
};
use portico_kernel::{
    BffHeaderSigner, BffSignedContext, HttpMethod, ProxyDispatch, ProxyRoutePlan, TraceContext,
};

use crate::handlers::{
    PortalSseEvent, PortalState, UpstreamHttpResponse, parse_http1_response, percent_encode_query,
};
use crate::principal::ResolvedPrincipal;

/// Result of evaluating a principal's Cedar RBAC/RLS/OBO access against a slice manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SliceProxyAccess {
    Allowed { rls_venue: String, can_write: bool },
    Denied { code: &'static str, reason: String },
}

fn slice_proxy_dataset(manifest: &CapabilityManifest) -> DatasetId {
    DatasetId::parse(format!("{}.proxy", manifest.security.namespace))
        .expect("valid manifest namespace proxy dataset")
}

/// Evaluates Cedar RBAC, RLS, AI Agent OBO intersection, and instant revocation for any
/// vertical slice purely from its `CapabilityManifest`.
pub fn evaluate_manifest_slice_access(
    state: &PortalState,
    manifest: &CapabilityManifest,
    resolved: &ResolvedPrincipal,
    required_write_action: Option<&ActionName>,
) -> SliceProxyAccess {
    let revocations = state.revocation_store();
    let ds = slice_proxy_dataset(manifest);
    let view_action = manifest.view_action();

    let live_eval = state.live_evaluator();
    let view_cap = AuthPipeline::new()
        .authenticate(
            resolved.principal.clone(),
            resolved.subject_roles.clone(),
            resolved.agent_roles.clone(),
        )
        .evaluate(&live_eval, &view_action, &ds, &[], false)
        .and_then(|auth| auth.mint_capability::<()>(revocations.clone(), state.audit.clone()));

    let cap = match view_cap {
        Ok(c) => c,
        Err(CapError::DelegationRevoked { .. }) => {
            return SliceProxyAccess::Denied {
                code: "ERR_DELEGATION_REVOKED",
                reason: format!(
                    "AI Agent OBO delegation was revoked; {} access terminated.",
                    manifest.id.as_str()
                ),
            };
        }
        Err(err) => {
            return SliceProxyAccess::Denied {
                code: "ERR_FORBIDDEN",
                reason: format!("Cedar denied {} access: {err}", manifest.id.as_str()),
            };
        }
    };

    let rls_venue = cap
        .grant()
        .authz
        .rls_predicates
        .iter()
        .find_map(|p| match p {
            RlsPredicate::Eq { field, value } if field == "venue" => Some(value.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let write_action_to_check = required_write_action
        .cloned()
        .or_else(|| manifest.default_write_action());

    let can_write = write_action_to_check.as_ref().is_some_and(|action| {
        AuthPipeline::new()
            .authenticate(
                resolved.principal.clone(),
                resolved.subject_roles.clone(),
                resolved.agent_roles.clone(),
            )
            .evaluate(&live_eval, action, &ds, &[], false)
            .and_then(|auth| auth.mint_capability::<()>(revocations, state.audit.clone()))
            .is_ok()
    });

    if let Some(req_action) = required_write_action
        && !can_write
    {
        return SliceProxyAccess::Denied {
            code: "ERR_FORBIDDEN",
            reason: format!(
                "Cedar forbids {} for principal '{}' ({}).",
                req_action.as_str(),
                resolved.display_name,
                resolved.role_badge
            ),
        };
    }

    let _ = cap.execute(|_| Ok(()));
    SliceProxyAccess::Allowed {
        rls_venue,
        can_write,
    }
}

pub fn render_slice_denied_html(slice_id: &str, code: &str, reason: &str) -> String {
    crate::generated::shell_views::render_slice_denied_html(
        crate::generated::shell_views::SliceDeniedModel {
            slice_id: slice_id.to_owned(),
            code: code.to_owned(),
            reason: reason.to_owned(),
        },
    )
}

fn html_fragment_response(status: StatusCode, body: String) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn extract_query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then_some(v)
    })
}

/// Normalizes human display/role strings into strict printable US-ASCII so HTTP/1.1
/// header parsers across Rust, Python (`latin-1`), and Node.js (`latin-1`) see byte-identical
/// values when verifying `X-Portico-Signature`.
fn sanitize_header_ascii(input: &str) -> String {
    let normalized = input
        .replace('·', "|")
        .replace('∩', "&")
        .replace('→', "->");
    normalized
        .chars()
        .filter(|&c| c.is_ascii() && !c.is_ascii_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

fn build_trusted_slice_headers(
    signer: &BffHeaderSigner,
    method: HttpMethod,
    path_and_query: &str,
    resolved: &ResolvedPrincipal,
    rls_venue: &str,
    can_write: bool,
) -> Vec<(&'static str, String)> {
    let principal = sanitize_header_ascii(&resolved.principal_slug);
    let display_name = sanitize_header_ascii(&resolved.display_name);
    let role = sanitize_header_ascii(&resolved.role_badge);
    let rls = sanitize_header_ascii(rls_venue);
    let actor = sanitize_header_ascii(resolved.principal.actor_id());
    let subject = sanitize_header_ascii(
        resolved
            .principal
            .subject_id()
            .map_or("", portico_core::UserId::as_str),
    );
    let delegation = sanitize_header_ascii(
        resolved
            .principal
            .delegation_id()
            .map_or("", portico_core::DelegationId::as_str),
    );
    let tenant = sanitize_header_ascii(&resolved.tenant_id);
    let signed_ctx = BffSignedContext {
        method: method.as_str(),
        path: path_and_query,
        principal: &principal,
        display_name: &display_name,
        role: &role,
        rls_venue: &rls,
        can_write,
        actor: &actor,
        subject: &subject,
        delegation: &delegation,
        tenant_id: None,
    };
    let [ts_hdr, sig_hdr] = signer.sign_headers(&signed_ctx);
    vec![
        ("X-Portico-Principal", principal),
        ("X-Portico-Display-Name", display_name),
        ("X-Portico-Role", role),
        ("X-Portico-Rls-Venue", rls),
        ("X-Portico-Tenant", tenant),
        (
            "X-Portico-Can-Write",
            if can_write { "true" } else { "false" }.to_owned(),
        ),
        ts_hdr,
        sig_hdr,
    ]
}

fn to_portico_http_method(method: &Method) -> Option<HttpMethod> {
    match *method {
        Method::GET => Some(HttpMethod::Get),
        Method::POST => Some(HttpMethod::Post),
        Method::PUT => Some(HttpMethod::Put),
        Method::PATCH => Some(HttpMethod::Patch),
        Method::DELETE => Some(HttpMethod::Delete),
        Method::OPTIONS => Some(HttpMethod::Options),
        Method::HEAD => Some(HttpMethod::Head),
        _ => None,
    }
}

fn collect_client_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, val)| {
            let v = val.to_str().ok()?;
            Some((name.as_str().to_owned(), v.to_owned()))
        })
        .collect()
}

struct SliceHttpRequest<'a> {
    manifest: &'a CapabilityManifest,
    principal: &'a portico_core::Principal,
    method: HttpMethod,
    path_and_query: &'a str,
    client_headers: &'a [(String, String)],
    extra_headers: &'a [(&'a str, String)],
    payload: Option<(&'a [u8], Option<&'a str>)>,
    timeout: Duration,
}

async fn forward_slice_http(req: &SliceHttpRequest<'_>) -> Result<UpstreamHttpResponse, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    let slice_id = req.manifest.id.as_str();
    let method = req.method;
    let incoming_tp = req
        .client_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
        .map(|(_, v)| v.as_str());
    let traceparent = TraceContext::from_header_or_new(incoming_tp).traceparent();
    let plan = ProxyRoutePlan::resolve(
        req.manifest,
        req.path_and_query,
        method,
        req.principal,
        &traceparent,
        req.client_headers,
    )
    .map_err(|e| format!("failed to resolve ProxyRoutePlan for {slice_id}: {e}"))?;

    let (target_url, mut outbound_headers) = match plan.dispatch {
        ProxyDispatch::Forward {
            target_url,
            headers,
            ..
        } => {
            let hdrs: Vec<(String, String)> = headers
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            (target_url, hdrs)
        }
        ProxyDispatch::InProcess { .. } => {
            return Err(format!("{slice_id} expects a remote HTTP upstream"));
        }
    };

    for (k, v) in req.extra_headers {
        outbound_headers.push(((*k).to_owned(), v.clone()));
    }

    let without_scheme = target_url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported upstream scheme in '{target_url}'"))?;
    let (host_port, req_path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    let verb = method.as_str();
    let (req_body, ct) = req.payload.map_or_else(
        || (Vec::new(), None),
        |(b, c)| (b.to_vec(), c.map(ToOwned::to_owned)),
    );
    let svc_label = slice_id.to_owned();

    let io_future = async move {
        let mut stream = TcpStream::connect(host_port)
            .await
            .map_err(|e| format!("{svc_label} ({host_port}) unreachable: {e}"))?;

        let mut req_buf = format!(
            "{verb} {req_path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n"
        );
        for (name, value) in &outbound_headers {
            use std::fmt::Write as _;
            let _ = write!(req_buf, "{name}: {value}\r\n");
        }
        if !req_body.is_empty()
            || matches!(method, HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch)
        {
            use std::fmt::Write as _;
            if let Some(c) = ct {
                let _ = write!(req_buf, "Content-Type: {c}\r\n");
            }
            let _ = write!(req_buf, "Content-Length: {}\r\n", req_body.len());
        }
        req_buf.push_str("\r\n");

        stream
            .write_all(req_buf.as_bytes())
            .await
            .map_err(|e| format!("failed writing request to {svc_label}: {e}"))?;
        if !req_body.is_empty() {
            stream
                .write_all(&req_body)
                .await
                .map_err(|e| format!("failed writing body to {svc_label}: {e}"))?;
        }
        stream
            .flush()
            .await
            .map_err(|e| format!("failed flushing request to {svc_label}: {e}"))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("failed reading response from {svc_label}: {e}"))?;

        parse_http1_response(&raw)
    };

    tokio::time::timeout(req.timeout, io_future)
        .await
        .map_err(|_| format!("{slice_id} request timed out"))?
}

/// Fetches initial SSR HTML fragment for any `render-slot` vertical slice purely from its manifest.
pub async fn fetch_render_slot_ssr_html(
    state: &PortalState,
    slice_id: &str,
    resolved: &ResolvedPrincipal,
    symbol: &str,
) -> String {
    let Some(manifest) = state
        .kernel
        .manifests()
        .into_iter()
        .find(|m| m.id.as_str() == slice_id)
    else {
        return render_slice_denied_html(
            slice_id,
            "ERR_SLICE_NOT_FOUND",
            &format!("slice '{slice_id}' is not registered in PlatformKernel"),
        );
    };

    match evaluate_manifest_slice_access(state, &manifest, resolved, None) {
        SliceProxyAccess::Denied { code, reason } => {
            render_slice_denied_html(slice_id, code, &reason)
        }
        SliceProxyAccess::Allowed {
            rls_venue,
            can_write,
        } => {
            let sym = if symbol.is_empty() { "ALL" } else { symbol };
            let entry_sub_path = manifest
                .widgets
                .iter()
                .find(|w| w.runtime == WidgetRuntime::RenderSlot)
                .and_then(|w| w.entry.strip_prefix(manifest.service.mount_path.as_str()))
                .filter(|p| p.starts_with('/'))
                .unwrap_or("/fragment");
            let sep = if entry_sub_path.contains('?') { "&" } else { "?" };
            let path = format!("{entry_sub_path}{sep}symbol={}", percent_encode_query(sym));
            let hdrs = build_trusted_slice_headers(
                state.bff_signer(),
                HttpMethod::Get,
                &path,
                resolved,
                &rls_venue,
                can_write,
            );
            match forward_slice_http(&SliceHttpRequest {
                manifest: &manifest,
                principal: &resolved.principal,
                method: HttpMethod::Get,
                path_and_query: &path,
                client_headers: &[],
                extra_headers: &hdrs,
                payload: None,
                timeout: crate::constants::RENDER_SLOT_SSR_TIMEOUT,
            })
            .await
            {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    String::from_utf8_lossy(&resp.body).into_owned()
                }
                Ok(resp) => render_slice_denied_html(
                    slice_id,
                    "ERR_UPSTREAM_HTTP",
                    &format!("{slice_id} upstream returned HTTP {}", resp.status),
                ),
                Err(err) => crate::generated::shell_views::render_ssr_fallback_card_html(
                    slice_id.to_owned(),
                    err,
                ),
            }
        }
    }
}

fn proxy_slice_sse_response(
    state: PortalState,
    manifest: CapabilityManifest,
    resolved: ResolvedPrincipal,
    path_and_query: String,
    rls_venue: String,
    can_write: bool,
) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);

    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        use tokio::net::TcpStream;

        let traceparent = TraceContext::generate().traceparent();
        let Ok(plan) = ProxyRoutePlan::resolve(
            &manifest,
            &path_and_query,
            HttpMethod::Get,
            &resolved.principal,
            &traceparent,
            &[],
        ) else {
            return;
        };

        let ProxyDispatch::Forward {
            target_url,
            headers,
            ..
        } = plan.dispatch
        else {
            return;
        };

        let Some(without_scheme) = target_url.strip_prefix("http://") else {
            return;
        };
        let (host_port, req_path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/sse"),
        };

        let Ok(stream) = TcpStream::connect(host_port).await else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut req_buf = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n"
        );
        for (k, v) in headers.iter() {
            use std::fmt::Write as _;
            let _ = write!(req_buf, "{k}: {v}\r\n");
        }
        for (k, v) in build_trusted_slice_headers(
            state.bff_signer(),
            HttpMethod::Get,
            &path_and_query,
            &resolved,
            &rls_venue,
            can_write,
        ) {
            use std::fmt::Write as _;
            let _ = write!(req_buf, "{k}: {v}\r\n");
        }
        req_buf.push_str("\r\n");
        if reader.get_mut().write_all(req_buf.as_bytes()).await.is_err() {
            return;
        }

        // Skip upstream HTTP response headers until blank line.
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) if line == "\r\n" || line == "\n" => break,
                Ok(_) => {}
            }
        }

        // Forward SSE frames while monitoring instant OBO revocation.
        let mut event_name = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        if !data_lines.is_empty() {
                            if let SliceProxyAccess::Denied { code, reason } =
                                evaluate_manifest_slice_access(&state, &manifest, &resolved, None)
                            {
                                let html =
                                    render_slice_denied_html(manifest.id.as_str(), code, &reason);
                                let payload = serde_json::json!({
                                    "selector": "host",
                                    "mode": "innerHTML",
                                    "html": html,
                                })
                                .to_string();
                                let _ = tx
                                    .send(Ok(Event::default()
                                        .event("portico-patch-elements")
                                        .data(payload)))
                                    .await;
                                break;
                            }
                            let mut ev = Event::default().data(data_lines.join("\n"));
                            if !event_name.is_empty() {
                                ev = ev.event(event_name.clone());
                            }
                            if tx.send(Ok(ev)).await.is_err() {
                                break;
                            }
                            event_name.clear();
                            data_lines.clear();
                        }
                    } else if let Some(ev_name) = trimmed.strip_prefix("event:") {
                        event_name = ev_name.trim().to_owned();
                    } else if let Some(d) = trimmed.strip_prefix("data:") {
                        data_lines.push(d.trim_start().to_owned());
                    }
                }
            }
        }
    });

    Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(crate::constants::SSE_KEEP_ALIVE_INTERVAL))
        .into_response()
}

/// Manifest-driven generic Axum BFF reverse proxy for `/mfe/{slice_id}/{*tail}`.
pub async fn proxy_manifest_slice(
    State(state): State<PortalState>,
    Path((slice_id, tail)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state
        .metrics()
        .proxy_requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let Some(manifest) = state
        .kernel
        .manifests()
        .into_iter()
        .find(|m| m.id.as_str() == slice_id)
    else {
        return html_fragment_response(
            StatusCode::NOT_FOUND,
            render_slice_denied_html(
                &slice_id,
                "ERR_SLICE_NOT_FOUND",
                &format!("No capability '{slice_id}' is registered."),
            ),
        );
    };

    if manifest.service.transport == ServiceTransport::InProcess
        || manifest.service.upstream.is_none()
    {
        return html_fragment_response(
            StatusCode::NOT_FOUND,
            render_slice_denied_html(
                &slice_id,
                "ERR_SLICE_NO_UPSTREAM",
                &format!("Capability '{slice_id}' has no remote upstream configured."),
            ),
        );
    }

    let Some(http_method) = to_portico_http_method(&method) else {
        return html_fragment_response(
            StatusCode::METHOD_NOT_ALLOWED,
            render_slice_denied_html(
                &slice_id,
                "ERR_METHOD_NOT_ALLOWED",
                &format!("HTTP method '{method}' is not supported by the Portico BFF proxy."),
            ),
        );
    };

    let clean_tail = tail.trim_start_matches('/');
    let sub_path = format!("/{clean_tail}");
    let path_and_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("{sub_path}?{q}"),
        _ => sub_path.clone(),
    };

    let principal_param = extract_query_param(uri.query(), "principal");
    let tenant_param = extract_query_param(uri.query(), "tenant");
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        principal_param,
        tenant_param,
    ) {
        Ok(r) => r,
        Err(err) => {
            return html_fragment_response(
                StatusCode::UNAUTHORIZED,
                render_slice_denied_html(&slice_id, "ERR_INVALID_JWT", &err.to_string()),
            );
        }
    };

    if let Err(eval) = state.check_feature_flag(&format!("slice.{slice_id}"), &resolved) {
        return crate::feature_flags::feature_disabled_json_response(&eval);
    }

    let is_mutation = matches!(
        http_method,
        HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch | HttpMethod::Delete
    );
    let required_action = manifest.resolve_route_action(http_method.as_str(), &sub_path);
    let write_check = is_mutation.then_some(&required_action);

    let wants_sse = http_method == HttpMethod::Get
        && (clean_tail == "sse"
            || headers
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("text/event-stream")));

    if extract_query_param(uri.query(), "fault").is_some_and(|f| f.eq_ignore_ascii_case("error")) {
        return html_fragment_response(
            StatusCode::SERVICE_UNAVAILABLE,
            render_slice_denied_html(
                &slice_id,
                "ERR_UPSTREAM_HTTP_503",
                "Simulated upstream HTTP 503 fault for fail-closed portlet verification.",
            ),
        );
    }

    let (rls_venue, can_write) =
        match evaluate_manifest_slice_access(&state, &manifest, &resolved, write_check) {
            SliceProxyAccess::Allowed {
                rls_venue,
                can_write,
            } => (rls_venue, can_write),
            SliceProxyAccess::Denied { code, reason } => {
                if wants_sse {
                    let html = render_slice_denied_html(&slice_id, code, &reason);
                    let payload = serde_json::json!({
                        "selector": "host",
                        "mode": "innerHTML",
                        "html": html,
                    })
                    .to_string();
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(2);
                    let _ = tx
                        .try_send(Ok(Event::default()
                            .event("portico-patch-elements")
                            .data(payload)));
                    return Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
                        .into_response();
                }
                return html_fragment_response(
                    StatusCode::FORBIDDEN,
                    render_slice_denied_html(&slice_id, code, &reason),
                );
            }
        };

    if wants_sse {
        return proxy_slice_sse_response(
            state,
            manifest,
            resolved,
            path_and_query,
            rls_venue,
            can_write,
        );
    }

    let client_hdrs = collect_client_headers(&headers);
    let trusted_hdrs = build_trusted_slice_headers(
        state.bff_signer(),
        http_method,
        &path_and_query,
        &resolved,
        &rls_venue,
        can_write,
    );
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let payload = if body.is_empty() && !is_mutation {
        None
    } else {
        Some((body.as_ref(), content_type))
    };

    match forward_slice_http(&SliceHttpRequest {
        manifest: &manifest,
        principal: &resolved.principal,
        method: http_method,
        path_and_query: &path_and_query,
        client_headers: &client_hdrs,
        extra_headers: &trusted_hdrs,
        payload,
        timeout: crate::constants::UPSTREAM_PROXY_TIMEOUT,
    })
    .await
    {
        Ok(resp) => {
            if is_mutation && (200..300).contains(&resp.status) {
                let ds = slice_proxy_dataset(&manifest);
                let verb = http_method.as_str();
                let rec = state.audit.record_for_principal(
                    &resolved.principal,
                    required_action,
                    ds.as_str(),
                    AuditDecision::Allow,
                    vec![format!("proxy_{}:{clean_tail}", verb.to_ascii_lowercase())],
                    format!("{} -> {slice_id} {verb} /{clean_tail}", resolved.display_name),
                );
                state.broadcast_sse(PortalSseEvent::AuditUpdated {
                    audit_count: state.audit.snapshot().len(),
                    latest_sequence: rec.sequence,
                    message: format!("{} -> {slice_id} {verb} /{clean_tail}", resolved.display_name),
                });
            }
            let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
            let resp_ct = resp
                .content_type
                .unwrap_or_else(|| "text/html; charset=utf-8".to_owned());
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, resp_ct)
                .header(header::CACHE_CONTROL, "no-store")
                .body(axum::body::Body::from(resp.body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(err) => html_fragment_response(
            StatusCode::BAD_GATEWAY,
            render_slice_denied_html(&slice_id, "ERR_UPSTREAM_UNAVAILABLE", &err),
        ),
    }
}
