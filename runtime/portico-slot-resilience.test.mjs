import test from "node:test";
import assert from "node:assert/strict";

import {
  SLOT_HEALTH,
  computeBackoffMs,
  classifyHttpStatus,
  createSlotResilienceMachine,
  buildFailClosedCardHtml,
  buildDegradedBannerHtml,
} from "./portico-slot-resilience.js";

test("computeBackoffMs produces capped exponential backoff", () => {
  assert.equal(computeBackoffMs(1, { baseDelayMs: 2000, maxDelayMs: 30000 }), 2000);
  assert.equal(computeBackoffMs(2, { baseDelayMs: 2000, maxDelayMs: 30000 }), 4000);
  assert.equal(computeBackoffMs(3, { baseDelayMs: 2000, maxDelayMs: 30000 }), 8000);
  assert.equal(computeBackoffMs(6, { baseDelayMs: 2000, maxDelayMs: 30000 }), 30000);
});

test("classifyHttpStatus preserves Cedar 401/403 as authz gates and flags 5xx/404/408 as failures", () => {
  assert.deepEqual(classifyHttpStatus(200), { ok: true, kind: "ok", code: "OK" });
  assert.deepEqual(classifyHttpStatus(403), { ok: true, kind: "authz", code: "ERR_FORBIDDEN" });
  assert.deepEqual(classifyHttpStatus(401), {
    ok: true,
    kind: "authz",
    code: "ERR_UNAUTHENTICATED",
  });
  assert.equal(classifyHttpStatus(503).ok, false);
  assert.equal(classifyHttpStatus(503).code, "ERR_SLOT_HTTP_503");
  assert.equal(classifyHttpStatus(504).code, "ERR_SLOT_TIMEOUT_504");
  assert.equal(classifyHttpStatus(404).code, "ERR_SLOT_NOT_FOUND");
});

test("resilience machine distinguishes partial degradation from complete fail-closed failure and recovers cleanly", () => {
  const machine = createSlotResilienceMachine({ maxAutoRetries: 2, baseDelayMs: 1000 });

  // Partial failure BEFORE any valid content escalates to complete fail-closed (`failed`)
  const s1 = machine.recordPartialFailure({ code: "ERR_SSE_DROP", message: "SSE lost" });
  assert.equal(s1.state, SLOT_HEALTH.FAILED);
  assert.equal(s1.consecutiveFailures, 1);
  assert.equal(s1.nextRetryMs, 1000);
  assert.equal(s1.circuitOpen, false);

  // Recovery succeeds -> healthy, hasValidContent = true
  machine.beginRecovery({ manual: false });
  const ok1 = machine.markHealthy();
  assert.equal(ok1.state, SLOT_HEALTH.HEALTHY);
  assert.equal(ok1.hasValidContent, true);
  assert.equal(ok1.consecutiveFailures, 0);
  assert.equal(ok1.totalRecoveries, 1);

  // Partial failure AFTER valid content transitions to `degraded` (preserving visible DOM)
  const d1 = machine.recordPartialFailure({ code: "ERR_SSE_DROP", message: "SSE dropped" });
  assert.equal(d1.state, SLOT_HEALTH.DEGRADED);
  assert.equal(d1.nextRetryMs, 1000);
  assert.equal(d1.circuitOpen, false);

  const d2 = machine.recordPartialFailure({ code: "ERR_SSE_DROP", message: "SSE dropped again" });
  assert.equal(d2.nextRetryMs, 2000);
  assert.equal(d2.circuitOpen, false);

  // Exceeding maxAutoRetries trips the circuit breaker (stops retry storms)
  const d3 = machine.recordPartialFailure({ code: "ERR_SSE_DROP", message: "Still down" });
  assert.equal(d3.circuitOpen, true);
  assert.equal(d3.nextRetryMs, null);

  // Manual retry resets circuit breaker and enters recovering -> healthy
  const rec = machine.beginRecovery({ manual: true });
  assert.equal(rec.state, SLOT_HEALTH.RECOVERING);
  assert.equal(rec.circuitOpen, false);
  assert.equal(rec.consecutiveFailures, 0);

  // Re-open circuit and verify connectivity-restored resetCircuit clears it even when manual=false
  machine.recordCompleteFailure({ code: "ERR_OFFLINE", message: "offline" });
  machine.recordCompleteFailure({ code: "ERR_OFFLINE", message: "offline" });
  const tripped = machine.recordCompleteFailure({ code: "ERR_OFFLINE", message: "offline" });
  assert.equal(tripped.circuitOpen, true);
  const autoReconnect = machine.beginRecovery({ manual: false, resetCircuit: true });
  assert.equal(autoReconnect.state, SLOT_HEALTH.RECOVERING);
  assert.equal(autoReconnect.circuitOpen, false);
  assert.equal(autoReconnect.consecutiveFailures, 0);

  const ok2 = machine.markHealthy();
  assert.equal(ok2.state, SLOT_HEALTH.HEALTHY);
  assert.equal(ok2.totalRecoveries, 2);
});

test("fail-closed and degraded HTML builders escape untrusted text and emit accessible roles", () => {
  const failedHtml = buildFailClosedCardHtml({
    title: 'Risk <script>evil()</script>',
    runtime: "iframe",
    code: "ERR_IFRAME_TIMEOUT",
    message: "Timed out after 6s",
    endpoint: "/mfe/legacy_risk/embed",
    consecutiveFailures: 3,
    circuitOpen: true,
  });
  assert.ok(failedHtml.includes('role="alert"'));
  assert.ok(failedHtml.includes('data-slot-fallback="failed"'));
  assert.ok(failedHtml.includes('data-pt-recover="retry"'));
  assert.ok(failedHtml.includes("CIRCUIT OPEN"));
  assert.ok(!failedHtml.includes("<script>"));

  const degradedHtml = buildDegradedBannerHtml({
    code: "ERR_SSE_DISCONNECTED",
    message: "Stream interrupted",
    nextRetryMs: 4000,
  });
  assert.ok(degradedHtml.includes('role="status"'));
  assert.ok(degradedHtml.includes('data-slot-fallback="degraded"'));
  assert.ok(degradedHtml.includes("Retrying in 4s"));
});
