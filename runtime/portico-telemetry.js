// Zero-dependency Edge-Scrubbed Widget RUM Telemetry SDK (`@portico/telemetry`).
// Collects per-widget mount durations, error counts, long tasks, and interactions
// in a bounded in-memory ring buffer, scrubbing PII from URLs and metadata at the edge
// before dispatching via `navigator.sendBeacon` (with `fetch(..., { keepalive: true })` fallback).

export const REDACTED = "[REDACTED]";

export const DEFAULT_SENSITIVE_KEYS = Object.freeze([
  "q",
  "query",
  "actor",
  "principal",
  "email",
  "token",
  "secret",
  "password",
  "authorization",
  "key",
  "session",
  "user",
  "impersonator",
]);

function buildSensitiveKeySet(extraKeys) {
  const set = new Set(DEFAULT_SENSITIVE_KEYS);
  if (extraKeys) {
    for (const k of extraKeys) {
      if (k != null && String(k).trim().length > 0) {
        set.add(String(k).trim().toLowerCase());
      }
    }
  }
  return set;
}

function clampDurationMs(value) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

function looksLikeUrlWithQuery(str) {
  if (typeof str !== "string" || !str.includes("?")) return false;
  return (
    str.startsWith("http://") ||
    str.startsWith("https://") ||
    str.startsWith("//") ||
    str.startsWith("/") ||
    str.startsWith("?")
  );
}

/**
 * Parses a relative or absolute URL and redacts sensitive query parameter values
 * (and any embedded URL credentials) to `"[REDACTED]"` while preserving path and
 * non-sensitive parameters (e.g., `symbol`, `zen`, `workspace`).
 *
 * @param {string} urlString
 * @param {Iterable<string>} [sensitiveKeys]
 * @returns {string}
 */
export function scrubUrl(urlString, sensitiveKeys) {
  if (typeof urlString !== "string") return "";
  const trimmed = urlString.trim();
  if (trimmed.length === 0) return "";

  const sensitiveSet = buildSensitiveKeySet(sensitiveKeys);
  const isAbsolute = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  const isProtocolRelative = trimmed.startsWith("//");
  const isQueryOnly = trimmed.startsWith("?");
  const isLeadingSlash = trimmed.startsWith("/") && !isProtocolRelative;

  try {
    const parseInput = isProtocolRelative ? `https:${trimmed}` : trimmed;
    const parsed = new URL(parseInput, "http://portico.invalid");

    const parts = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      if (sensitiveSet.has(k.toLowerCase())) {
        parts.push(`${encodeURIComponent(k)}=${REDACTED}`);
      } else {
        parts.push(new URLSearchParams([[k, v]]).toString());
      }
    }
    const search = parts.length > 0 ? `?${parts.join("&")}` : "";
    const hash = parsed.hash || "";

    if (isAbsolute) {
      // Rebuild origin without embedded username/password credentials.
      const hostPort = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
      const origin = hostPort ? `${parsed.protocol}//${hostPort}` : parsed.origin;
      return `${origin}${parsed.pathname}${search}${hash}`;
    }
    if (isProtocolRelative) {
      const hostPort = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
      return `//${hostPort}${parsed.pathname}${search}${hash}`;
    }
    if (isQueryOnly) {
      return `${search}${hash}`;
    }
    if (isLeadingSlash) {
      return `${parsed.pathname}${search}${hash}`;
    }
    // Relative path without leading slash (e.g. "workspace?q=secret")
    const relPath = parsed.pathname.startsWith("/") ? parsed.pathname.slice(1) : parsed.pathname;
    return `${relPath}${search}${hash}`;
  } catch {
    return REDACTED;
  }
}

/**
 * Recursively scrubs sensitive keys (and URL-shaped strings with query params)
 * from metadata payloads before buffering or transmission.
 *
 * @param {unknown} obj
 * @param {Iterable<string>} [sensitiveKeys]
 * @returns {unknown}
 */
export function scrubPayload(obj, sensitiveKeys) {
  const sensitiveSet = buildSensitiveKeySet(sensitiveKeys);
  const seen = new WeakSet();

  function walk(value) {
    if (value == null) return value;
    if (typeof value === "string") {
      return looksLikeUrlWithQuery(value) ? scrubUrl(value, sensitiveSet) : value;
    }
    if (typeof value !== "object") return value;
    if (value instanceof Date) return value.toISOString();
    if (seen.has(value)) return "[Circular]";
    seen.add(value);

    if (Array.isArray(value)) {
      return value.map((item) => walk(item));
    }

    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (sensitiveSet.has(k.toLowerCase())) {
        out[k] = REDACTED;
      } else {
        out[k] = walk(v);
      }
    }
    return out;
  }

  return walk(obj);
}

/**
 * Creates a bounded, edge-scrubbed RUM telemetry client.
 *
 * @param {object} [options]
 * @param {string} [options.endpoint="/api/telemetry/rum"]
 * @param {number} [options.maxBuffer=50]
 * @param {number} [options.flushIntervalMs=10000]
 * @param {(payload: object, endpoint: string) => unknown} [options.transport]
 * @param {string | (() => string)} [options.pageUrl]
 * @param {Iterable<string>} [options.sensitiveKeys]
 */
export function createTelemetryClient(options = {}) {
  const endpoint =
    typeof options?.endpoint === "string" && options.endpoint.trim().length > 0
      ? options.endpoint.trim()
      : "/api/telemetry/rum";
  const maxBuffer = Math.max(1, Math.floor(Number(options?.maxBuffer ?? 50) || 50));
  const flushIntervalMs = Math.max(0, Number(options?.flushIntervalMs ?? 10000) || 0);
  const customTransport = typeof options?.transport === "function" ? options.transport : null;
  const pageUrlOption = options?.pageUrl;
  const sensitiveSet = buildSensitiveKeySet(options?.sensitiveKeys);

  /** @type {Array<object>} */
  const buffer = [];
  /** @type {Map<string, { mounts: number, totalMountMs: number, maxMountMs: number, errors: number }>} */
  const widgetStats = new Map();

  let flushedCount = 0;
  let droppedCount = 0;
  let started = false;
  let flushTimer = null;
  let onVisibilityChange = null;
  let onPageHide = null;
  /** @type {Array<PerformanceObserver>} */
  const observers = [];

  function ensureWidgetStat(widgetId) {
    let st = widgetStats.get(widgetId);
    if (!st) {
      st = { mounts: 0, totalMountMs: 0, maxMountMs: 0, errors: 0 };
      widgetStats.set(widgetId, st);
    }
    return st;
  }

  function pushEvent(event) {
    if (buffer.length >= maxBuffer) {
      buffer.shift();
      droppedCount += 1;
    }
    buffer.push(event);
    return event;
  }

  function resolvePageUrl() {
    let raw = "";
    if (typeof pageUrlOption === "function") {
      try {
        raw = String(pageUrlOption() ?? "");
      } catch {
        raw = "";
      }
    } else if (typeof pageUrlOption === "string") {
      raw = pageUrlOption;
    } else if (typeof location !== "undefined" && typeof location.href === "string") {
      raw = location.href;
    }
    return scrubUrl(raw, sensitiveSet);
  }

  function recordMount(widgetId, durationMs, meta = {}) {
    const id = String(widgetId || "unknown");
    const safeMs = clampDurationMs(durationMs);
    const st = ensureWidgetStat(id);
    st.mounts += 1;
    st.totalMountMs += safeMs;
    if (safeMs > st.maxMountMs) st.maxMountMs = safeMs;

    return pushEvent({
      kind: "mount",
      widgetId: id,
      durationMs: safeMs,
      meta: scrubPayload(meta && typeof meta === "object" ? meta : {}, sensitiveSet),
      ts: Date.now(),
    });
  }

  function recordError(widgetId, code, message, meta = {}) {
    const id = String(widgetId || "unknown");
    const st = ensureWidgetStat(id);
    st.errors += 1;

    return pushEvent({
      kind: "error",
      widgetId: id,
      code: String(code || "ERR_UNKNOWN"),
      message: String(message || ""),
      meta: scrubPayload(meta && typeof meta === "object" ? meta : {}, sensitiveSet),
      ts: Date.now(),
    });
  }

  function recordLongTask(durationMs, attribution = "shell", meta = {}) {
    const safeMs = clampDurationMs(durationMs);
    return pushEvent({
      kind: "long_task",
      durationMs: safeMs,
      attribution: String(attribution || "shell"),
      meta: scrubPayload(meta && typeof meta === "object" ? meta : {}, sensitiveSet),
      ts: Date.now(),
    });
  }

  function recordInteraction(name, durationMs, meta = {}) {
    const safeMs = clampDurationMs(durationMs);
    return pushEvent({
      kind: "interaction",
      name: String(name || "interaction"),
      durationMs: safeMs,
      meta: scrubPayload(meta && typeof meta === "object" ? meta : {}, sensitiveSet),
      ts: Date.now(),
    });
  }

  function getStats() {
    const widgets = {};
    for (const [id, st] of widgetStats.entries()) {
      widgets[id] = {
        mounts: st.mounts,
        avgMountMs: st.mounts > 0 ? st.totalMountMs / st.mounts : 0,
        maxMountMs: st.maxMountMs,
        errors: st.errors,
      };
    }
    return {
      buffered: buffer.length,
      flushedCount,
      droppedCount,
      widgets,
    };
  }

  function flush() {
    if (buffer.length === 0) {
      return { flushed: 0, transport: "noop" };
    }

    const events = buffer.splice(0, buffer.length);
    const payload = {
      events,
      sentAt: Date.now(),
      page: resolvePageUrl(),
    };
    flushedCount += events.length;

    if (customTransport) {
      try {
        const res = customTransport(payload, endpoint);
        if (res && typeof res.catch === "function") {
          res.catch(() => {});
        }
      } catch {
        // Telemetry dispatch must never throw into host app.
      }
      return { flushed: events.length, transport: "custom", payload };
    }

    const body = JSON.stringify(payload);

    if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
      try {
        const beaconBody =
          typeof Blob === "function" ? new Blob([body], { type: "application/json" }) : body;
        const queued = navigator.sendBeacon(endpoint, beaconBody);
        if (queued) {
          return { flushed: events.length, transport: "beacon", payload };
        }
      } catch {
        // Fall through to fetch keepalive.
      }
    }

    if (typeof fetch === "function") {
      try {
        const p = fetch(endpoint, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body,
          keepalive: true,
        });
        if (p && typeof p.catch === "function") {
          p.catch(() => {});
        }
        return { flushed: events.length, transport: "fetch", payload };
      } catch {
        // Ignore network errors.
      }
    }

    return { flushed: events.length, transport: "none", payload };
  }

  function start() {
    if (started) return;
    started = true;

    if (flushIntervalMs > 0) {
      flushTimer = setInterval(() => {
        flush();
      }, flushIntervalMs);
      if (flushTimer && typeof flushTimer.unref === "function") {
        flushTimer.unref();
      }
    }

    onVisibilityChange = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        flush();
      }
    };
    onPageHide = () => {
      flush();
    };

    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    if (typeof globalThis !== "undefined" && typeof globalThis.addEventListener === "function") {
      globalThis.addEventListener("pagehide", onPageHide);
    }

    if (typeof PerformanceObserver === "function") {
      try {
        const longTaskObserver = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            const attr = entry.attribution?.[0]?.name || entry.name || "shell";
            recordLongTask(entry.duration, attr);
          }
        });
        longTaskObserver.observe({ type: "longtask", buffered: true });
        observers.push(longTaskObserver);
      } catch {
        // `longtask` entryType not supported in this runtime.
      }

      try {
        const eventObserver = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            recordInteraction(entry.name || "event", entry.duration);
          }
        });
        eventObserver.observe({ type: "event", buffered: true, durationThreshold: 40 });
        observers.push(eventObserver);
      } catch {
        // `event` timing entryType not supported in this runtime.
      }
    }
  }

  function stop() {
    if (!started) return;
    started = false;

    if (flushTimer) {
      clearInterval(flushTimer);
      flushTimer = null;
    }
    if (
      onVisibilityChange &&
      typeof document !== "undefined" &&
      typeof document.removeEventListener === "function"
    ) {
      document.removeEventListener("visibilitychange", onVisibilityChange);
    }
    if (
      onPageHide &&
      typeof globalThis !== "undefined" &&
      typeof globalThis.removeEventListener === "function"
    ) {
      globalThis.removeEventListener("pagehide", onPageHide);
    }
    onVisibilityChange = null;
    onPageHide = null;

    while (observers.length > 0) {
      const obs = observers.pop();
      try {
        obs.disconnect();
      } catch {
        // Ignore disconnect errors.
      }
    }
  }

  return {
    recordMount,
    recordError,
    recordLongTask,
    recordInteraction,
    getStats,
    flush,
    start,
    stop,
  };
}

/**
 * Convenience initializer that creates a telemetry client, attaches it to
 * `globalThis.__porticoTelemetry`, and starts periodic/lifecycle flushing.
 */
export function initPortalTelemetry(options = {}) {
  const client = createTelemetryClient(options);
  if (options?.global !== false && typeof globalThis !== "undefined") {
    globalThis.__porticoTelemetry = client;
  }
  if (options?.autoStart !== false) {
    client.start();
  }
  return client;
}
