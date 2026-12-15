// Zero-dependency Fail-Closed Portlet Resilience & Self-Recovery Controller (`@portico/slot-resilience`).
// Provides strict per-slot fault isolation for `<portico-iframe-slot>`, `<portico-render-slot>`, and `<portico-slot>`:
// - Explicit health states: `healthy` | `degraded` (partial failure, existing content preserved) |
//   `failed` (complete fail-closed fallback, broken/hung DOM neutralized) | `recovering`
// - Exponential backoff with jitter-free deterministic schedule + circuit breaker (`maxFailures`)
// - Distinguishes Cedar 403 authorization gates (preserved as server-rendered restriction cards)
//   from transient/infrastructure failures (5xx, 404, 408, network errors, timeouts, runtime crashes).

export const SLOT_HEALTH = Object.freeze({
  HEALTHY: "healthy",
  DEGRADED: "degraded",
  FAILED: "failed",
  RECOVERING: "recovering",
});

export const DEFAULT_RESILIENCE_OPTIONS = Object.freeze({
  baseDelayMs: 2000,
  maxDelayMs: 30000,
  maxAutoRetries: 3,
  timeoutMs: 8000,
});

/**
 * Computes capped exponential backoff delay in milliseconds for 1-based `attempt`.
 */
export function computeBackoffMs(attempt, opts = {}) {
  const base = Number(opts.baseDelayMs ?? DEFAULT_RESILIENCE_OPTIONS.baseDelayMs);
  const max = Number(opts.maxDelayMs ?? DEFAULT_RESILIENCE_OPTIONS.maxDelayMs);
  const safeAttempt = Math.max(1, Math.floor(Number(attempt) || 1));
  return Math.min(max, base * 2 ** (safeAttempt - 1));
}

/**
 * Classifies an HTTP status code from a portlet upstream:
 * - 2xx -> `{ ok: true, kind: "ok" }`
 * - 401 / 403 -> `{ ok: true, kind: "authz" }` (fail-closed Cedar/auth restriction card rendered by server, NOT an infra crash)
 * - 408 / 429 / 5xx / 404 -> `{ ok: false, kind: "failure", code }`
 */
export function classifyHttpStatus(status) {
  const code = Number(status) || 0;
  if (code >= 200 && code < 300) {
    return { ok: true, kind: "ok", code: "OK" };
  }
  if (code === 401 || code === 403) {
    return { ok: true, kind: "authz", code: code === 401 ? "ERR_UNAUTHENTICATED" : "ERR_FORBIDDEN" };
  }
  if (code === 408 || code === 504) {
    return { ok: false, kind: "failure", code: `ERR_SLOT_TIMEOUT_${code}` };
  }
  if (code === 429) {
    return { ok: false, kind: "failure", code: "ERR_SLOT_RATE_LIMITED" };
  }
  if (code >= 500) {
    return { ok: false, kind: "failure", code: `ERR_SLOT_HTTP_${code}` };
  }
  if (code === 404) {
    return { ok: false, kind: "failure", code: "ERR_SLOT_NOT_FOUND" };
  }
  return { ok: false, kind: "failure", code: `ERR_SLOT_HTTP_${code || "NET"}` };
}

/**
 * Pure, framework-agnostic state machine managing a single portlet's health, failure count,
 * partial vs. complete failure semantics, circuit breaker, and graceful recovery transitions.
 */
export function createSlotResilienceMachine(options = {}) {
  const cfg = { ...DEFAULT_RESILIENCE_OPTIONS, ...options };
  let state = SLOT_HEALTH.HEALTHY;
  let consecutiveFailures = 0;
  let totalFailures = 0;
  let totalRecoveries = 0;
  let hasValidContent = Boolean(options.initialValidContent);
  let lastError = null;
  let circuitOpen = false;
  let nextRetryMs = null;

  const snapshot = () => ({
    state,
    consecutiveFailures,
    totalFailures,
    totalRecoveries,
    hasValidContent,
    circuitOpen,
    nextRetryMs,
    lastError: lastError ? { ...lastError } : null,
  });

  return {
    snapshot,

    markHealthy() {
      const wasUnhealthy = state !== SLOT_HEALTH.HEALTHY;
      state = SLOT_HEALTH.HEALTHY;
      hasValidContent = true;
      consecutiveFailures = 0;
      circuitOpen = false;
      nextRetryMs = null;
      lastError = null;
      if (wasUnhealthy) totalRecoveries += 1;
      return snapshot();
    },

    /**
     * Records a partial failure (e.g., SSE disconnect, secondary action failure, missed heartbeat)
     * when the portlet still has valid content to show. If the portlet has never rendered valid
     * content, escalates to complete `failed` (fail-closed).
     */
    recordPartialFailure({ code = "ERR_SLOT_DEGRADED", message = "Partial failure", source = "" } = {}) {
      if (!hasValidContent) {
        return this.recordCompleteFailure({ code, message, source });
      }
      consecutiveFailures += 1;
      totalFailures += 1;
      state = SLOT_HEALTH.DEGRADED;
      circuitOpen = consecutiveFailures > cfg.maxAutoRetries;
      nextRetryMs = circuitOpen ? null : computeBackoffMs(consecutiveFailures, cfg);
      lastError = {
        code: String(code),
        message: String(message),
        source: String(source),
        partial: true,
        at: Date.now(),
      };
      return snapshot();
    },

    /**
     * Records a complete failure (initial load failure, fatal runtime crash, iframe error/timeout).
     * Always fails closed (`state = "failed"`).
     */
    recordCompleteFailure({ code = "ERR_SLOT_FAILED", message = "Portlet failed to render", source = "" } = {}) {
      consecutiveFailures += 1;
      totalFailures += 1;
      state = SLOT_HEALTH.FAILED;
      circuitOpen = consecutiveFailures > cfg.maxAutoRetries;
      nextRetryMs = circuitOpen ? null : computeBackoffMs(consecutiveFailures, cfg);
      lastError = {
        code: String(code),
        message: String(message),
        source: String(source),
        partial: false,
        at: Date.now(),
      };
      return snapshot();
    },

    /**
     * Begins a recovery attempt (manual retry or connectivity-restored reset clears circuit breaker;
     * automatic backoff retry preserves failure counter).
     */
    beginRecovery({ manual = false, resetCircuit = manual } = {}) {
      if (resetCircuit) {
        consecutiveFailures = 0;
        circuitOpen = false;
      }
      state = SLOT_HEALTH.RECOVERING;
      nextRetryMs = null;
      return snapshot();
    },
  };
}

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Builds an accessible (`role="alert"`) fail-closed fallback card HTML string for complete portlet failure.
 * Keeps sibling portlets completely unaffected while giving clear error info and recovery controls.
 */
export function buildFailClosedCardHtml({
  title = "Portlet",
  runtime = "slot",
  code = "ERR_SLOT_FAILED",
  message = "This portlet encountered an error and was isolated.",
  endpoint = "",
  consecutiveFailures = 1,
  circuitOpen = false,
  nextRetryMs = null,
} = {}) {
  const retryInfo = circuitOpen
    ? "Automatic retries paused (circuit open) — click Retry Portlet when upstream is healthy."
    : nextRetryMs
      ? `Automatic recovery scheduled in ${Math.max(1, Math.round(nextRetryMs / 1000))}s (attempt ${consecutiveFailures}).`
      : "Click Retry Portlet to attempt immediate recovery.";

  return `<div class="portico-slot-fallback" role="alert" aria-live="assertive" data-slot-fallback="failed" data-error-code="${escapeHtml(code)}">
  <div class="w-inline" style="flex-wrap:wrap;gap:6px;">
    <span class="pill pill-danger mono">${escapeHtml(code)}</span>
    <span class="pill mono">${escapeHtml(runtime)} · fail-closed</span>
    ${circuitOpen ? '<span class="pill pill-warning mono">CIRCUIT OPEN</span>' : ""}
  </div>
  <h4 class="portico-slot-fallback-title">${escapeHtml(title)} is temporarily unavailable</h4>
  <p class="portico-slot-fallback-msg">${escapeHtml(message)}</p>
  <p class="portico-slot-fallback-meta">Other portlets on this page are isolated and continue operating normally. ${escapeHtml(retryInfo)}</p>
  <div class="w-inline" style="flex-wrap:wrap;gap:8px;margin-top:4px;">
    <button type="button" class="btn btn-primary btn-sm" data-pt-recover="retry">Retry Portlet</button>
    <button type="button" class="btn btn-sm" data-pt-recover="reload">Hard Reload Slot</button>
  </div>
  <details class="portico-slot-fallback-details">
    <summary>Diagnostic details</summary>
    <div class="mono" style="margin-top:6px;font-size:11px;line-height:1.5;">
      <div>code: ${escapeHtml(code)}</div>
      <div>runtime: ${escapeHtml(runtime)}</div>
      ${endpoint ? `<div>source: ${escapeHtml(endpoint)}</div>` : ""}
      <div>consecutive_failures: ${Number(consecutiveFailures)}</div>
    </div>
  </details>
</div>`;
}

/**
 * Builds an accessible (`role="status"`, `aria-live="polite"`) non-destructive degraded banner HTML
 * for partial portlet failures where previously rendered content remains visible and usable.
 */
export function buildDegradedBannerHtml({
  code = "ERR_SLOT_DEGRADED",
  message = "Live updates temporarily interrupted — showing last known good view.",
  circuitOpen = false,
  nextRetryMs = null,
} = {}) {
  const retryText = circuitOpen
    ? "Auto-retry paused"
    : nextRetryMs
      ? `Retrying in ${Math.max(1, Math.round(nextRetryMs / 1000))}s`
      : "Reconnecting…";

  return `<div class="portico-slot-degraded-banner" role="status" aria-live="polite" data-slot-fallback="degraded" data-error-code="${escapeHtml(code)}">
  <div class="w-inline" style="flex-wrap:wrap;gap:6px;min-width:0;">
    <span class="pill pill-warning mono">PARTIAL · ${escapeHtml(code)}</span>
    <span class="portico-slot-degraded-text">${escapeHtml(message)} (${escapeHtml(retryText)})</span>
  </div>
  <div class="w-inline" style="gap:6px;flex-shrink:0;">
    <button type="button" class="btn btn-sm" data-pt-recover="retry">Retry Now</button>
  </div>
</div>`;
}
