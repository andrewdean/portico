// Zero-dependency Last-Value Replay Event Bus (`@portico/bus-replay`).
// Decouples micro-frontend/portlet mount timing by caching the latest event per
// `(channel, topic)` pair and synchronously replaying it to late subscribers.

const DEFAULT_CHANNEL = "global";
const DEFAULT_MAX_ENTRIES = 128;
const MAX_CONTRACT_VIOLATIONS = 50;
const BUILTIN_VERSIONED_PREFIX = "portico.event.v1.";

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validateSymbolSelected(payload) {
  if (!isPlainObject(payload)) {
    return "payload must be an object with a non-empty string symbol (<= 24 chars)";
  }
  if (typeof payload.symbol !== "string" || payload.symbol.trim().length === 0) {
    return "payload.symbol must be a non-empty string";
  }
  if (payload.symbol.length > 24) {
    return "payload.symbol must be at most 24 characters";
  }
  return null;
}

function validatePolicyReloaded(payload) {
  if (!isPlainObject(payload)) {
    return "payload must be an object with non-empty string slice_id and finite number generation";
  }
  const errors = [];
  if (typeof payload.slice_id !== "string" || payload.slice_id.trim().length === 0) {
    errors.push("payload.slice_id must be a non-empty string");
  }
  if (typeof payload.generation !== "number" || !Number.isFinite(payload.generation)) {
    errors.push("payload.generation must be a finite number");
  }
  return errors.length > 0 ? errors : null;
}

function validateRevocationChanged(payload) {
  if (!isPlainObject(payload)) {
    return "payload must be an object with non-empty string delegation_id and boolean revoked";
  }
  const errors = [];
  if (typeof payload.delegation_id !== "string" || payload.delegation_id.trim().length === 0) {
    errors.push("payload.delegation_id must be a non-empty string");
  }
  if (typeof payload.revoked !== "boolean") {
    errors.push("payload.revoked must be a boolean");
  }
  return errors.length > 0 ? errors : null;
}

function validateTenantChanged(payload) {
  if (!isPlainObject(payload)) {
    return "payload must be an object with a non-empty string tenant";
  }
  if (typeof payload.tenant !== "string" || payload.tenant.trim().length === 0) {
    return "payload.tenant must be a non-empty string";
  }
  return null;
}

const BUILTIN_VALIDATORS = Object.freeze([
  ["portico.event.v1.symbol_selected", validateSymbolSelected],
  ["portico.event.v1.policy_reloaded", validatePolicyReloaded],
  ["portico.event.v1.revocation_changed", validateRevocationChanged],
  ["portico.event.v1.tenant_changed", validateTenantChanged],
]);

function normalizeValidationResult(result) {
  if (result === null || result === true || result === undefined) {
    return [];
  }
  if (result === false) {
    return ["event payload failed contract validation"];
  }
  if (typeof result === "string") {
    const trimmed = result.trim();
    return trimmed.length > 0 ? [trimmed] : [];
  }
  if (Array.isArray(result)) {
    const errors = [];
    for (const item of result) {
      if (item != null) {
        const msg = String(item).trim();
        if (msg.length > 0) errors.push(msg);
      }
    }
    return errors;
  }
  return [String(result)];
}

function normalizeChannel(channel) {
  if (channel == null) return DEFAULT_CHANNEL;
  const s = String(channel).trim();
  return s.length > 0 ? s : DEFAULT_CHANNEL;
}

function bufferKey(channel, topic) {
  return `${channel}::${topic}`;
}

function cloneEvent(event, extra) {
  const base = {
    topic: event.topic,
    channel: event.channel,
    payload: event.payload,
    source: event.source,
    meta: event.meta ? { ...event.meta } : {},
    ts: event.ts,
    seq: event.seq,
  };
  return extra ? { ...base, ...extra } : base;
}

/**
 * Creates an isolated last-value replay event bus instance.
 *
 * @param {object} [options]
 * @param {number} [options.maxEntries=128] Maximum number of `(channel, topic)` entries retained (LRU eviction).
 * @param {boolean} [options.dispatchDom=true] Whether to mirror published events as `CustomEvent("portico:bus")` on `globalThis`.
 * @param {(err: unknown, event: object) => void} [options.onError] Optional hook called when a subscriber throws.
 */
export function createReplayBus(options = {}) {
  const maxEntries =
    options?.maxEntries === 0
      ? 0
      : Math.max(1, Math.floor(Number(options?.maxEntries ?? DEFAULT_MAX_ENTRIES) || DEFAULT_MAX_ENTRIES));
  const dispatchDom = options?.dispatchDom !== false;
  const onError = typeof options?.onError === "function" ? options.onError : null;

  /** @type {Map<string, object>} */
  const buffer = new Map();
  /** @type {Set<{ topic: string, channel: string, handler: Function, active: boolean }>} */
  const subscribers = new Set();
  /** @type {Map<string, (payload: unknown) => unknown>} */
  const schemas = new Map(BUILTIN_VALIDATORS);
  /** @type {Array<{ topic: string, channel: string, source: string, errors: string[], ts: number, rejected: boolean }>} */
  const violations = [];
  let seq = 0;

  function recordViolation(entry) {
    violations.push(entry);
    if (violations.length > MAX_CONTRACT_VIOLATIONS) {
      violations.splice(0, violations.length - MAX_CONTRACT_VIOLATIONS);
    }
  }

  /**
   * Registers (or replaces) a runtime contract validator for a topic.
   * `validatorFn(payload)` should return `null` or `true` when valid,
   * or a string error message / array of error messages when invalid.
   */
  function registerSchema(topic, validatorFn) {
    if (typeof topic !== "string" || topic.trim().length === 0) {
      throw new TypeError("portico-bus-replay: topic must be a non-empty string");
    }
    if (typeof validatorFn !== "function") {
      throw new TypeError("portico-bus-replay: validatorFn must be a function");
    }
    schemas.set(topic.trim(), validatorFn);
  }

  /**
   * Validates `payload` against the schema registered for `topic`, if any.
   * Returns `{ valid: boolean, errors: string[] }`.
   */
  function validateEvent(topic, payload) {
    if (typeof topic !== "string" || topic.trim().length === 0) {
      return { valid: false, errors: ["topic must be a non-empty string"] };
    }
    const cleanTopic = topic.trim();
    const validator = schemas.get(cleanTopic);
    if (!validator) {
      return { valid: true, errors: [] };
    }
    try {
      const errors = normalizeValidationResult(validator(payload));
      return { valid: errors.length === 0, errors };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { valid: false, errors: [msg || "contract validator threw an error"] };
    }
  }

  /**
   * Returns recent contract violations (capped at 50 entries, oldest -> newest).
   */
  function getContractViolations() {
    return violations.map((v) => ({
      topic: v.topic,
      channel: v.channel,
      source: v.source,
      errors: [...v.errors],
      ts: v.ts,
      rejected: v.rejected,
    }));
  }

  function safeInvoke(handler, event) {
    try {
      handler(event);
    } catch (err) {
      if (onError) {
        try {
          onError(err, event);
        } catch {
          // Never allow error handler itself to break bus delivery.
        }
      }
    }
  }

  function storeEvent(event) {
    if (maxEntries <= 0) return;
    const key = bufferKey(event.channel, event.topic);
    if (buffer.has(key)) {
      // Refresh LRU recency.
      buffer.delete(key);
    } else if (buffer.size >= maxEntries) {
      const oldestKey = buffer.keys().next().value;
      if (oldestKey !== undefined) {
        buffer.delete(oldestKey);
      }
    }
    buffer.set(key, event);
  }

  function dispatchDomEvent(event) {
    if (!dispatchDom) return;
    if (
      typeof CustomEvent === "function" &&
      typeof globalThis !== "undefined" &&
      typeof globalThis.dispatchEvent === "function"
    ) {
      try {
        globalThis.dispatchEvent(new CustomEvent("portico:bus", { detail: cloneEvent(event) }));
      } catch {
        // Ignore DOM dispatch errors in restricted/non-DOM environments.
      }
    }
  }

  /**
   * Publishes an event to a topic on a channel, stores it in the replay buffer,
   * notifies all matching subscribers, and mirrors to a `"portico:bus"` CustomEvent when available.
   */
  function publish(topic, payload, opts = {}) {
    if (typeof topic !== "string" || topic.trim().length === 0) {
      throw new TypeError("portico-bus-replay: topic must be a non-empty string");
    }
    const cleanTopic = topic.trim();
    const channel = normalizeChannel(opts?.channel);
    const source = opts?.source != null ? String(opts.source) : "shell";
    const meta = opts?.meta && typeof opts.meta === "object" ? { ...opts.meta } : {};

    if (schemas.has(cleanTopic)) {
      const validation = validateEvent(cleanTopic, payload);
      if (!validation.valid) {
        const isVersionedBuiltIn = cleanTopic.startsWith(BUILTIN_VERSIONED_PREFIX);
        const shouldReject =
          opts?.strict === true || (isVersionedBuiltIn && opts?.allowInvalid !== true);

        recordViolation({
          topic: cleanTopic,
          channel,
          source,
          errors: validation.errors,
          ts: Date.now(),
          rejected: shouldReject,
        });

        try {
          globalThis.__porticoTelemetry?.recordError?.(
            "portico-bus",
            "ERR_BUS_CONTRACT",
            `Contract violation on "${cleanTopic}": ${validation.errors.join("; ")}`,
            {
              topic: cleanTopic,
              channel,
              source,
              errors: [...validation.errors],
              rejected: shouldReject,
            },
          );
        } catch {
          // Never allow telemetry errors to break bus delivery.
        }

        if (shouldReject) {
          return null;
        }
      }
    }

    seq += 1;
    const event = {
      topic: cleanTopic,
      channel,
      payload,
      source,
      meta,
      ts: Date.now(),
      seq,
    };

    storeEvent(event);

    // Snapshot subscriber list so unsubscribe/subscribe during dispatch stays safe.
    for (const sub of Array.from(subscribers)) {
      if (!sub.active) continue;
      const topicMatch = sub.topic === cleanTopic || sub.topic === "*";
      const channelMatch = sub.channel === channel || sub.channel === "*";
      if (topicMatch && channelMatch) {
        safeInvoke(sub.handler, cloneEvent(event));
      }
    }

    dispatchDomEvent(event);

    return cloneEvent(event);
  }

  /**
   * Subscribes to a topic (or `"*"` for all topics) on a channel (default `"global"`, or `"*"` for all channels).
   * When `replay` is true (default), synchronously replays any matching buffered last event(s) with `replayed: true`.
   * Returns an idempotent `unsubscribe()` function.
   */
  function subscribe(topic, handler, opts = {}) {
    if (typeof topic !== "string" || topic.trim().length === 0) {
      throw new TypeError("portico-bus-replay: topic must be a non-empty string");
    }
    if (typeof handler !== "function") {
      throw new TypeError("portico-bus-replay: handler must be a function");
    }

    const cleanTopic = topic.trim();
    const channel = normalizeChannel(opts?.channel);
    const replay = opts?.replay !== false;

    const entry = {
      topic: cleanTopic,
      channel,
      handler,
      active: true,
    };
    subscribers.add(entry);

    const unsubscribe = () => {
      if (!entry.active) return;
      entry.active = false;
      subscribers.delete(entry);
    };

    if (replay) {
      if (cleanTopic !== "*" && channel !== "*") {
        const last = buffer.get(bufferKey(channel, cleanTopic));
        if (last && entry.active) {
          safeInvoke(handler, cloneEvent(last, { replayed: true }));
        }
      } else {
        for (const cached of Array.from(buffer.values())) {
          if (!entry.active) break;
          const topicMatch = cleanTopic === "*" || cached.topic === cleanTopic;
          const channelMatch = channel === "*" || cached.channel === channel;
          if (topicMatch && channelMatch) {
            safeInvoke(handler, cloneEvent(cached, { replayed: true }));
          }
        }
      }
    }

    return unsubscribe;
  }

  /**
   * Returns the last buffered event for `(channel, topic)`, or `null` if none exists.
   */
  function getLast(topic, channel = DEFAULT_CHANNEL) {
    if (typeof topic !== "string" || topic.trim().length === 0) return null;
    const key = bufferKey(normalizeChannel(channel), topic.trim());
    const found = buffer.get(key);
    return found ? cloneEvent(found) : null;
  }

  /**
   * Returns a snapshot array of all buffered latest events (ordered oldest -> newest).
   */
  function snapshot() {
    return Array.from(buffer.values(), (ev) => cloneEvent(ev));
  }

  /**
   * Clears buffered events:
   * - `clear()` clears the entire buffer.
   * - `clear(topic)` clears `(DEFAULT_CHANNEL, topic)`.
   * - `clear(topic, channel)` clears `(channel, topic)` (supports `"*"` wildcard on either argument).
   * - `clear(undefined, channel)` clears all entries for `channel`.
   */
  function clear(topic, channel) {
    if (topic === undefined && channel === undefined) {
      buffer.clear();
      return;
    }

    const hasTopic = typeof topic === "string" && topic.trim().length > 0;
    const cleanTopic = hasTopic ? topic.trim() : "*";
    const hasChannel = typeof channel === "string" && channel.trim().length > 0;
    const cleanChannel = hasChannel ? channel.trim() : hasTopic ? DEFAULT_CHANNEL : "*";

    if (cleanTopic === "*" && cleanChannel === "*") {
      buffer.clear();
      return;
    }

    if (cleanTopic !== "*" && cleanChannel !== "*") {
      buffer.delete(bufferKey(cleanChannel, cleanTopic));
      return;
    }

    for (const [key, ev] of Array.from(buffer.entries())) {
      const topicMatch = cleanTopic === "*" || ev.topic === cleanTopic;
      const channelMatch = cleanChannel === "*" || ev.channel === cleanChannel;
      if (topicMatch && channelMatch) {
        buffer.delete(key);
      }
    }
  }

  /**
   * Wipes ALL buffered events from the previous tenant across all channels, then
   * publishes `"portico.event.v1.tenant_changed"` on channel `"global"` so live and
   * late subscribers immediately drop previous tenant state.
   */
  function resetForTenantSwitch(nextTenant) {
    const raw = nextTenant == null ? "" : String(nextTenant).trim();
    const tenant = raw.length > 0 ? raw : "production";
    clear();
    return publish("portico.event.v1.tenant_changed", { tenant }, { channel: DEFAULT_CHANNEL });
  }

  return {
    publish,
    subscribe,
    getLast,
    snapshot,
    clear,
    registerSchema,
    validateEvent,
    getContractViolations,
    resetForTenantSwitch,
  };
}

export const bus =
  typeof globalThis !== "undefined" && globalThis.__porticoBus
    ? globalThis.__porticoBus
    : createReplayBus();

if (typeof globalThis !== "undefined" && !globalThis.__porticoBus) {
  globalThis.__porticoBus = bus;
}

export default bus;
