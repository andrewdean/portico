//! Zero-dependency operational primitives for the `Portico` Platform Kernel:
//! - Thread-safe per-key token-bucket [`RateLimiter`] with HTTP `Retry-After` computation
//! - Bounded in-memory [`OtlpTracer`] ring buffer (256-span cap) with standard OTLP/HTTP
//!   JSON (`resourceSpans`) serialization and optional collector export endpoint

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::adapters::http_client::{HttpEndpoint, send_http1};
use crate::json_util::write_escaped_str;

// ---------------------------------------------------------------------------
// Zero-Dependency Token-Bucket Rate Limiter
// ---------------------------------------------------------------------------

/// Decision returned by [`RateLimiter::check`] for a single rate-limit key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    /// `true` when the request was granted a token and may proceed.
    pub allowed: bool,
    /// Whole tokens remaining in the bucket after evaluating this request.
    pub remaining: u32,
    /// Configured burst capacity (`X-RateLimit-Limit`).
    pub limit: u32,
    /// Whole seconds the caller should wait before retrying (`0` when `allowed == true`).
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe, per-key token-bucket rate limiter backed by `Mutex<HashMap<String, Bucket>>`.
#[derive(Clone)]
pub struct RateLimiter {
    capacity: u32,
    refill_per_sec: f64,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked_keys = self.buckets.lock().map_or(0, |g| g.len());
        f.debug_struct("RateLimiter")
            .field("capacity", &self.capacity)
            .field("refill_per_sec", &self.refill_per_sec)
            .field("tracked_keys", &tracked_keys)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Creates a new token-bucket rate limiter with maximum burst `capacity` and continuous
    /// refill rate `refill_per_sec` tokens per second.
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        let sanitized_rate = if refill_per_sec.is_finite() && refill_per_sec > 0.0 {
            refill_per_sec
        } else {
            0.0
        };
        Self {
            capacity,
            refill_per_sec: sanitized_rate,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Evaluates whether `key` (e.g. client IP, tenant, or principal id) is permitted to
    /// consume one token at the current monotonic instant.
    pub fn check(&self, key: &str) -> RateLimitDecision {
        self.check_at(key, Instant::now())
    }

    /// Deterministic variant of [`Self::check`] evaluated at an explicit monotonic [`Instant`].
    pub fn check_at(&self, key: &str, now: Instant) -> RateLimitDecision {
        if self.capacity == 0 {
            return RateLimitDecision {
                allowed: false,
                remaining: 0,
                limit: 0,
                retry_after_secs: 60,
            };
        }

        let mut guard = self
            .buckets
            .lock()
            .expect("RateLimiter Mutex poisoned");
        let cap_f64 = f64::from(self.capacity);
        let bucket = guard
            .entry(key.to_owned())
            .or_insert_with(|| Bucket {
                tokens: cap_f64,
                last_refill: now,
            });

        let elapsed_secs = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        if elapsed_secs > 0.0 && self.refill_per_sec > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed_secs * self.refill_per_sec).min(cap_f64);
            bucket.last_refill = now;
        }

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            let remaining = saturating_floor_u32(bucket.tokens, self.capacity);
            RateLimitDecision {
                allowed: true,
                remaining,
                limit: self.capacity,
                retry_after_secs: 0,
            }
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let retry_after_secs = if self.refill_per_sec > 0.0 {
                saturating_ceil_u64(deficit / self.refill_per_sec)
            } else {
                60
            };
            RateLimitDecision {
                allowed: false,
                remaining: 0,
                limit: self.capacity,
                retry_after_secs,
            }
        }
    }

    /// Returns the configured maximum burst capacity.
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Returns the configured token refill rate per second.
    pub const fn refill_per_sec(&self) -> f64 {
        self.refill_per_sec
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn saturating_floor_u32(value: f64, max: u32) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        0
    } else {
        value.floor().min(f64::from(max)) as u32
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn saturating_ceil_u64(value: f64) -> u64 {
    if !value.is_finite() || value <= 0.0 {
        1
    } else if value >= 1e18 {
        u64::MAX
    } else {
        (value.ceil() as u64).max(1)
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency OTLP Span Collector & JSON Exporter
// ---------------------------------------------------------------------------

/// Default maximum number of spans retained in [`OtlpTracer`]'s bounded ring buffer.
pub const DEFAULT_MAX_OTLP_SPANS: usize = 256;

/// Single OpenTelemetry span captured by the `Portico` Portal BFF or vertical slice runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpSpan {
    /// 32-character lowercase hex W3C `trace-id`.
    pub trace_id: String,
    /// 16-character lowercase hex W3C `span-id`.
    pub span_id: String,
    /// Optional 16-character lowercase hex parent `span-id`.
    pub parent_span_id: Option<String>,
    /// Human-readable operation name (e.g. `"GET /api/trades"`).
    pub name: String,
    /// Originating service name (e.g. `"portico-portal"` or `"trades-10m-svc"`).
    pub service: String,
    /// HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Request URL path (e.g. `"/api/trades"`).
    pub path: String,
    /// HTTP response status code.
    pub status_code: u16,
    /// Span duration in milliseconds.
    pub duration_ms: u64,
    /// Span start timestamp in Unix epoch milliseconds.
    pub start_unix_ms: u64,
    /// Optional multi-tenant identifier associated with this request span.
    pub tenant_id: Option<String>,
}

#[derive(Debug, Default)]
struct OtlpTracerState {
    spans: VecDeque<OtlpSpan>,
    total_recorded: u64,
}

/// Thread-safe, bounded ring-buffer OTLP span collector (default cap: 256 spans) with
/// standard OTLP/HTTP JSON (`resourceSpans`) serialization and optional export endpoint.
#[derive(Clone)]
pub struct OtlpTracer {
    inner: Arc<Mutex<OtlpTracerState>>,
    max_spans: usize,
    /// Optional OTLP/HTTP JSON collector endpoint (e.g. `"http://127.0.0.1:4318/v1/traces"`).
    pub export_endpoint: Option<String>,
}

impl Default for OtlpTracer {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OtlpTracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (buffered, total) = self
            .inner
            .lock()
            .map_or((0, 0), |g| (g.spans.len(), g.total_recorded));
        f.debug_struct("OtlpTracer")
            .field("buffered_spans", &buffered)
            .field("max_spans", &self.max_spans)
            .field("total_recorded", &total)
            .field("export_endpoint", &self.export_endpoint)
            .finish()
    }
}

impl OtlpTracer {
    /// Creates a new `OtlpTracer` with the default 256-span ring buffer cap and no export endpoint.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_OTLP_SPANS)
    }

    /// Creates a new `OtlpTracer` with a custom ring buffer capacity.
    pub fn with_capacity(max_spans: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(OtlpTracerState {
                spans: VecDeque::with_capacity(max_spans.min(DEFAULT_MAX_OTLP_SPANS)),
                total_recorded: 0,
            })),
            max_spans,
            export_endpoint: None,
        }
    }

    /// Attaches an optional OTLP/HTTP JSON collector endpoint (e.g. `http://127.0.0.1:4318/v1/traces`).
    #[must_use]
    pub fn with_export_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        let trimmed = endpoint.into();
        self.export_endpoint = (!trimmed.trim().is_empty()).then_some(trimmed);
        self
    }

    /// Returns the configured OTLP/HTTP export endpoint, if any.
    pub fn export_endpoint(&self) -> Option<&str> {
        self.export_endpoint.as_deref()
    }

    /// Records a span into the bounded ring buffer, evicting the oldest span when full.
    pub fn record(&self, span: OtlpSpan) {
        let mut guard = self.inner.lock().expect("OtlpTracer Mutex poisoned");
        guard.total_recorded = guard.total_recorded.saturating_add(1);
        if self.max_spans > 0 {
            while guard.spans.len() >= self.max_spans {
                guard.spans.pop_front();
            }
            guard.spans.push_back(span);
        }
    }

    /// Returns up to `limit` most recently recorded spans in reverse-chronological order
    /// (newest first).
    pub fn recent(&self, limit: usize) -> Vec<OtlpSpan> {
        let guard = self.inner.lock().expect("OtlpTracer Mutex poisoned");
        guard.spans.iter().rev().take(limit).cloned().collect()
    }

    /// Returns the number of spans currently buffered in the ring.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("OtlpTracer Mutex poisoned")
            .spans
            .len()
    }

    /// Returns `true` if no spans are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the cumulative number of spans recorded since creation (including evicted spans).
    pub fn total_recorded(&self) -> u64 {
        self.inner
            .lock()
            .expect("OtlpTracer Mutex poisoned")
            .total_recorded
    }

    /// Serializes all currently buffered spans into a standard OpenTelemetry OTLP/HTTP JSON
    /// `ExportTraceServiceRequest` (`{"resourceSpans":[...]}`) payload.
    pub fn to_otlp_json(&self) -> String {
        let snapshot: Vec<OtlpSpan> = {
            let guard = self.inner.lock().expect("OtlpTracer Mutex poisoned");
            guard.spans.iter().cloned().collect()
        };
        Self::spans_to_otlp_json(&snapshot)
    }

    /// Pure serializer converting any slice of [`OtlpSpan`]s into a standard OTLP/HTTP JSON
    /// `resourceSpans` payload grouped deterministically by `service`.
    pub fn spans_to_otlp_json(spans: &[OtlpSpan]) -> String {
        let mut by_service: BTreeMap<&str, Vec<&OtlpSpan>> = BTreeMap::new();
        for span in spans {
            by_service
                .entry(span.service.as_str())
                .or_default()
                .push(span);
        }

        let mut out = String::from("{\"resourceSpans\":[");
        for (svc_idx, (service, svc_spans)) in by_service.into_iter().enumerate() {
            if svc_idx > 0 {
                out.push(',');
            }
            out.push_str("{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
            write_escaped_str(&mut out, service);
            out.push_str("}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"portico-kernel\",\"version\":\"0.1.0\"},\"spans\":[");

            for (span_idx, span) in svc_spans.into_iter().enumerate() {
                if span_idx > 0 {
                    out.push(',');
                }
                write_otlp_span_json(&mut out, span);
            }
            out.push_str("]}]}");
        }
        out.push_str("]}");
        out
    }

    /// Posts the current OTLP JSON payload to `export_endpoint` over HTTP/1.1 if configured.
    /// Returns `Ok(None)` when no `export_endpoint` is set, or `Ok(Some(status_code))` on send.
    pub fn export_http(&self, timeout: Duration) -> Result<Option<u16>, String> {
        let Some(url) = self.export_endpoint.as_deref() else {
            return Ok(None);
        };
        let endpoint = HttpEndpoint::parse(url, 4318)?;
        let payload = self.to_otlp_json();
        let req_path = if endpoint.base_path.is_empty() {
            "/v1/traces"
        } else {
            ""
        };
        let resp = send_http1(
            &endpoint,
            "POST",
            req_path,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            Some(&payload),
            timeout,
        )?;
        Ok(Some(resp.status))
    }
}

fn write_otlp_span_json(out: &mut String, span: &OtlpSpan) {
    let start_ns = u128::from(span.start_unix_ms).saturating_mul(1_000_000);
    let end_ns = u128::from(span.start_unix_ms.saturating_add(span.duration_ms))
        .saturating_mul(1_000_000);
    let status_code: u8 = if span.status_code >= 500 { 2 } else { 1 };

    out.push_str("{\"traceId\":");
    write_escaped_str(out, &span.trace_id);
    out.push_str(",\"spanId\":");
    write_escaped_str(out, &span.span_id);
    if let Some(parent) = &span.parent_span_id
        && !parent.is_empty()
    {
        out.push_str(",\"parentSpanId\":");
        write_escaped_str(out, parent);
    }
    out.push_str(",\"name\":");
    write_escaped_str(out, &span.name);
    let _ = write!(
        out,
        ",\"kind\":2,\"startTimeUnixNano\":\"{start_ns}\",\"endTimeUnixNano\":\"{end_ns}\",\"attributes\":["
    );

    out.push_str("{\"key\":\"http.request.method\",\"value\":{\"stringValue\":");
    write_escaped_str(out, &span.method);
    out.push_str("}},{\"key\":\"url.path\",\"value\":{\"stringValue\":");
    write_escaped_str(out, &span.path);
    let _ = write!(
        out,
        "}}}},{{\"key\":\"http.response.status_code\",\"value\":{{\"intValue\":\"{}\"}}}},{{\"key\":\"portico.duration_ms\",\"value\":{{\"intValue\":\"{}\"}}}}",
        span.status_code, span.duration_ms
    );
    if let Some(tid) = &span.tenant_id
        && !tid.is_empty()
    {
        out.push_str(",{\"key\":\"portico.tenant_id\",\"value\":{\"stringValue\":");
        write_escaped_str(out, tid);
        out.push_str("}}");
    }
    let _ = write!(out, "],\"status\":{{\"code\":{status_code}}}}}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_allows_burst_denies_when_exhausted_and_recovers_on_refill() {
        let limiter = RateLimiter::new(3, 2.0);
        let t0 = Instant::now();

        // Burst of 3 allowed with decrementing remaining tokens.
        let d1 = limiter.check_at("tenant:acme:alice", t0);
        assert_eq!(
            d1,
            RateLimitDecision {
                allowed: true,
                remaining: 2,
                limit: 3,
                retry_after_secs: 0,
            }
        );
        let d2 = limiter.check_at("tenant:acme:alice", t0);
        assert!(d2.allowed);
        assert_eq!(d2.remaining, 1);

        let d3 = limiter.check_at("tenant:acme:alice", t0);
        assert!(d3.allowed);
        assert_eq!(d3.remaining, 0);

        // 4th request at t0 is denied with positive retry_after_secs.
        let d4 = limiter.check_at("tenant:acme:alice", t0);
        assert!(!d4.allowed);
        assert_eq!(d4.remaining, 0);
        assert_eq!(d4.limit, 3);
        assert!(d4.retry_after_secs >= 1);

        // Independent key has its own full bucket.
        let other = limiter.check_at("tenant:beta:bob", t0);
        assert!(other.allowed);
        assert_eq!(other.remaining, 2);

        // After 600ms at 2.0 tokens/sec -> 1.2 tokens refilled -> next request succeeds!
        let t1 = t0 + Duration::from_millis(600);
        let d5 = limiter.check_at("tenant:acme:alice", t1);
        assert!(d5.allowed);
        assert_eq!(d5.remaining, 0);
        assert_eq!(d5.retry_after_secs, 0);

        // After a long pause (10s), tokens cap at capacity (3) and do not overflow.
        let t2 = t1 + Duration::from_secs(10);
        let d6 = limiter.check_at("tenant:acme:alice", t2);
        assert!(d6.allowed);
        assert_eq!(d6.remaining, 2);
    }

    #[test]
    fn otlp_tracer_records_enforces_ring_cap_and_formats_otlp_resource_spans_json() {
        let empty = OtlpTracer::new();
        assert!(empty.is_empty());
        assert_eq!(empty.total_recorded(), 0);
        assert_eq!(empty.to_otlp_json(), "{\"resourceSpans\":[]}");

        let tracer = OtlpTracer::new().with_export_endpoint("http://127.0.0.1:4318/v1/traces");
        assert_eq!(
            tracer.export_endpoint(),
            Some("http://127.0.0.1:4318/v1/traces")
        );

        for i in 0u64..300 {
            tracer.record(OtlpSpan {
                trace_id: format!("{i:032x}"),
                span_id: format!("{i:016x}"),
                parent_span_id: (i % 2 == 0).then(|| format!("{:016x}", i.saturating_add(1))),
                name: format!("GET /api/items/{i}"),
                service: if i % 2 == 0 {
                    "portico-portal".to_owned()
                } else {
                    "trades-10m-svc".to_owned()
                },
                method: "GET".to_owned(),
                path: format!("/api/items/{i}"),
                status_code: if i == 299 { 502 } else { 200 },
                duration_ms: 15,
                start_unix_ms: 1_700_000_000_000 + i * 10,
                tenant_id: (i == 299).then(|| "acme-eu".to_owned()),
            });
        }

        // Ring buffer is strictly capped at 256 while total_recorded tracks all 300.
        assert_eq!(tracer.total_recorded(), 300);
        assert_eq!(tracer.len(), DEFAULT_MAX_OTLP_SPANS);

        let recent = tracer.recent(3);
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].name, "GET /api/items/299");
        assert_eq!(recent[1].name, "GET /api/items/298");
        assert_eq!(recent[2].name, "GET /api/items/297");

        // Validate OTLP/HTTP JSON structure and key fields.
        let json = tracer.to_otlp_json();
        assert!(json.starts_with("{\"resourceSpans\":["));
        assert!(json.ends_with("]}"));
        assert!(json.contains("\"service.name\",\"value\":{\"stringValue\":\"portico-portal\"}"));
        assert!(json.contains("\"service.name\",\"value\":{\"stringValue\":\"trades-10m-svc\"}"));
        assert!(json.contains("\"scopeSpans\":[{\"scope\":{\"name\":\"portico-kernel\""));
        assert!(json.contains("\"portico.tenant_id\",\"value\":{\"stringValue\":\"acme-eu\"}"));
        assert!(json.contains("\"http.response.status_code\",\"value\":{\"intValue\":\"502\"}"));
        assert!(json.contains("\"status\":{\"code\":2}"));
        assert!(json.contains("\"status\":{\"code\":1}"));
        // Evicted span 0 must not appear; latest span 299 must appear.
        assert!(!json.contains("GET /api/items/0\""));
        assert!(json.contains("GET /api/items/299\""));
        // Verify balanced braces and brackets across the entire serialized OTLP document.
        let (mut braces, mut brackets) = (0i32, 0i32);
        let mut in_str = false;
        let mut esc = false;
        for ch in json.chars() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else {
                match ch {
                    '"' => in_str = true,
                    '{' => braces += 1,
                    '}' => braces -= 1,
                    '[' => brackets += 1,
                    ']' => brackets -= 1,
                    _ => {}
                }
            }
        }
        assert!(!in_str);
        assert_eq!(braces, 0);
        assert_eq!(brackets, 0);
    }
}
