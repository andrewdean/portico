import test from "node:test";
import assert from "node:assert/strict";

import defaultBus, { bus, createReplayBus } from "./portico-bus-replay.js";

test("late subscriber receives synchronous replay of the latest event with replayed: true", () => {
  const b = createReplayBus();
  b.publish("symbol_selected", { symbol: "AAPL" }, { source: "watchlist", meta: { rev: 1 } });
  const latest = b.publish(
    "symbol_selected",
    { symbol: "NVDA" },
    { source: "order-pad", meta: { rev: 2 } },
  );

  assert.equal(latest.seq, 2);
  assert.equal(latest.channel, "global");
  assert.equal(latest.source, "order-pad");
  assert.equal(typeof latest.ts, "number");

  const received = [];
  b.subscribe("symbol_selected", (ev) => received.push(ev));

  assert.equal(received.length, 1);
  assert.equal(received[0].replayed, true);
  assert.deepEqual(received[0].payload, { symbol: "NVDA" });
  assert.equal(received[0].source, "order-pad");
  assert.deepEqual(received[0].meta, { rev: 2 });
  assert.equal(received[0].seq, 2);

  // Subsequent live publish should NOT carry replayed: true
  b.publish("symbol_selected", { symbol: "MSFT" });
  assert.equal(received.length, 2);
  assert.equal(received[1].replayed, undefined);
  assert.deepEqual(received[1].payload, { symbol: "MSFT" });
  assert.equal(received[1].seq, 3);
});

test("subscribe with replay: false skips buffered event and only receives live publishes", () => {
  const b = createReplayBus();
  b.publish("principal_changed", { principal: "alice" });

  const received = [];
  b.subscribe("principal_changed", (ev) => received.push(ev), { replay: false });
  assert.equal(received.length, 0);

  b.publish("principal_changed", { principal: "bob" });
  assert.equal(received.length, 1);
  assert.deepEqual(received[0].payload, { principal: "bob" });
  assert.equal(received[0].replayed, undefined);
});

test("channels are strictly isolated for both live delivery and replay", () => {
  const b = createReplayBus();
  b.publish("symbol_selected", { symbol: "NVDA" }, { channel: "desk-a" });
  b.publish("symbol_selected", { symbol: "TSLA" }, { channel: "desk-b" });

  const aEvents = [];
  const bEvents = [];
  const globalEvents = [];

  b.subscribe("symbol_selected", (ev) => aEvents.push(ev), { channel: "desk-a" });
  b.subscribe("symbol_selected", (ev) => bEvents.push(ev), { channel: "desk-b" });
  b.subscribe("symbol_selected", (ev) => globalEvents.push(ev));

  assert.equal(aEvents.length, 1);
  assert.deepEqual(aEvents[0].payload, { symbol: "NVDA" });
  assert.equal(bEvents.length, 1);
  assert.deepEqual(bEvents[0].payload, { symbol: "TSLA" });
  assert.equal(globalEvents.length, 0);

  b.publish("symbol_selected", { symbol: "AMD" }, { channel: "desk-a" });
  assert.equal(aEvents.length, 2);
  assert.equal(bEvents.length, 1);
  assert.equal(globalEvents.length, 0);
});

test("wildcard channel subscription receives events and replays across all channels", () => {
  const b = createReplayBus();
  b.publish("symbol_selected", { symbol: "NVDA" }, { channel: "desk-a" });
  b.publish("symbol_selected", { symbol: "MSFT" }, { channel: "desk-b" });
  b.publish("other_topic", { ok: true }, { channel: "desk-a" });

  const allChannels = [];
  b.subscribe("symbol_selected", (ev) => allChannels.push(ev), { channel: "*" });

  assert.equal(allChannels.length, 2);
  assert.deepEqual(
    allChannels.map((e) => [e.channel, e.payload.symbol, e.replayed]),
    [
      ["desk-a", "NVDA", true],
      ["desk-b", "MSFT", true],
    ],
  );

  b.publish("symbol_selected", { symbol: "SPY" }, { channel: "global" });
  assert.equal(allChannels.length, 3);
  assert.equal(allChannels[2].channel, "global");
  assert.equal(allChannels[2].payload.symbol, "SPY");
  assert.equal(allChannels[2].replayed, undefined);
});

test("throwing subscriber is isolated and does not break other subscribers on live or replay", () => {
  const errors = [];
  const b = createReplayBus({ onError: (err, ev) => errors.push({ msg: err.message, seq: ev.seq }) });

  const healthy = [];
  b.subscribe("alert", () => {
    throw new Error("boom live");
  });
  b.subscribe("alert", (ev) => healthy.push(ev.payload));

  assert.doesNotThrow(() => {
    b.publish("alert", { id: 1 });
  });
  assert.deepEqual(healthy, [{ id: 1 }]);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].msg, "boom live");

  // Throwing during synchronous replay must also be caught cleanly
  assert.doesNotThrow(() => {
    b.subscribe("alert", () => {
      throw new Error("boom replay");
    });
  });
  assert.equal(errors.length, 2);
  assert.equal(errors[1].msg, "boom replay");
});

test("unsubscribe stops future deliveries and is idempotent", () => {
  const b = createReplayBus();
  const seen = [];
  const unsub = b.subscribe("tick", (ev) => seen.push(ev.payload));

  b.publish("tick", 1);
  unsub();
  unsub(); // idempotent
  b.publish("tick", 2);

  assert.deepEqual(seen, [1]);
});

test("getLast returns latest buffered event per channel or null when absent", () => {
  const b = createReplayBus();
  assert.equal(b.getLast("missing"), null);

  b.publish("theme", "dark");
  b.publish("theme", "light", { channel: "preview" });

  const g = b.getLast("theme");
  assert.equal(g.payload, "dark");
  assert.equal(g.channel, "global");

  const p = b.getLast("theme", "preview");
  assert.equal(p.payload, "light");
  assert.equal(p.channel, "preview");

  // Mutating returned snapshot must not corrupt internal state
  g.payload = "mutated";
  assert.equal(b.getLast("theme").payload, "dark");
});

test("snapshot returns buffered events and enforces maxEntries LRU eviction", () => {
  const b = createReplayBus({ maxEntries: 3 });
  b.publish("t1", 1);
  b.publish("t2", 2);
  b.publish("t3", 3);
  // Touch t1 so t2 becomes least-recently-used
  b.publish("t1", 10);
  // Publishing t4 evicts t2
  b.publish("t4", 4);

  const snap = b.snapshot();
  assert.equal(snap.length, 3);
  assert.deepEqual(
    snap.map((e) => [e.topic, e.payload]),
    [
      ["t3", 3],
      ["t1", 10],
      ["t4", 4],
    ],
  );
  assert.equal(b.getLast("t2"), null);
});

test("clear removes specific entry, specific channel, or entire buffer", () => {
  const b = createReplayBus();
  b.publish("a", 1);
  b.publish("b", 2);
  b.publish("a", 3, { channel: "desk-a" });
  b.publish("c", 4, { channel: "desk-a" });

  b.clear("a"); // default channel "global"
  assert.equal(b.getLast("a"), null);
  assert.equal(b.getLast("a", "desk-a")?.payload, 3);
  assert.equal(b.getLast("b")?.payload, 2);

  b.clear("a", "desk-a");
  assert.equal(b.getLast("a", "desk-a"), null);
  assert.equal(b.getLast("c", "desk-a")?.payload, 4);

  b.clear();
  assert.deepEqual(b.snapshot(), []);
});

test("default singleton bus is exposed on globalThis.__porticoBus and dispatches portico:bus CustomEvent", () => {
  assert.equal(defaultBus, bus);
  assert.equal(globalThis.__porticoBus, bus);

  const dispatched = [];
  const prevDispatch = globalThis.dispatchEvent;
  globalThis.dispatchEvent = (ev) => {
    dispatched.push(ev);
    return true;
  };
  try {
    const b = createReplayBus();
    b.publish("workspace_ready", { mode: "zen" }, { channel: "shell", source: "boot" });
    assert.equal(dispatched.length, 1);
    assert.equal(dispatched[0].type, "portico:bus");
    assert.equal(dispatched[0].detail.topic, "workspace_ready");
    assert.equal(dispatched[0].detail.channel, "shell");
    assert.deepEqual(dispatched[0].detail.payload, { mode: "zen" });
  } finally {
    if (prevDispatch === undefined) {
      delete globalThis.dispatchEvent;
    } else {
      globalThis.dispatchEvent = prevDispatch;
    }
  }
});

test("built-in portico.event.v1.* schemas validate payloads and reject malformed events by default", () => {
  const b = createReplayBus();

  // Valid payloads pass validateEvent
  assert.deepEqual(b.validateEvent("portico.event.v1.symbol_selected", { symbol: "AAPL" }), {
    valid: true,
    errors: [],
  });
  assert.deepEqual(
    b.validateEvent("portico.event.v1.policy_reloaded", { slice_id: "risk-v2", generation: 42 }),
    { valid: true, errors: [] },
  );
  assert.deepEqual(
    b.validateEvent("portico.event.v1.revocation_changed", { delegation_id: "del-9", revoked: true }),
    { valid: true, errors: [] },
  );
  assert.deepEqual(b.validateEvent("portico.event.v1.tenant_changed", { tenant: "acme" }), {
    valid: true,
    errors: [],
  });
  // Unregistered topic is valid by default
  assert.deepEqual(b.validateEvent("custom.unregistered", { anything: 123 }), {
    valid: true,
    errors: [],
  });

  // Invalid payloads fail validateEvent with descriptive errors
  const symTooLong = b.validateEvent("portico.event.v1.symbol_selected", {
    symbol: "A".repeat(25),
  });
  assert.equal(symTooLong.valid, false);
  assert.equal(symTooLong.errors.length, 1);

  const symEmpty = b.validateEvent("portico.event.v1.symbol_selected", { symbol: "   " });
  assert.equal(symEmpty.valid, false);

  const policyBad = b.validateEvent("portico.event.v1.policy_reloaded", {
    slice_id: "",
    generation: Number.NaN,
  });
  assert.equal(policyBad.valid, false);
  assert.equal(policyBad.errors.length, 2);

  const revBad = b.validateEvent("portico.event.v1.revocation_changed", {
    delegation_id: "del-1",
    revoked: "yes",
  });
  assert.equal(revBad.valid, false);

  const tenantBad = b.validateEvent("portico.event.v1.tenant_changed", null);
  assert.equal(tenantBad.valid, false);

  // Publishing a valid event succeeds and stores in buffer
  const seen = [];
  b.subscribe("portico.event.v1.symbol_selected", (ev) => seen.push(ev.payload));
  const okEv = b.publish("portico.event.v1.symbol_selected", { symbol: "NVDA" });
  assert.equal(okEv.payload.symbol, "NVDA");
  assert.equal(seen.length, 1);

  // Publishing malformed built-in event rejects by default without notifying subscribers or corrupting buffer
  const rejected = b.publish("portico.event.v1.symbol_selected", { symbol: "" });
  assert.equal(rejected, null);
  assert.equal(seen.length, 1);
  assert.deepEqual(b.getLast("portico.event.v1.symbol_selected").payload, { symbol: "NVDA" });

  // allowInvalid: true permits publishing on built-in topics while still recording the violation
  const forced = b.publish(
    "portico.event.v1.symbol_selected",
    { symbol: "" },
    { allowInvalid: true },
  );
  assert.notEqual(forced, null);
  assert.equal(seen.length, 2);
  assert.equal(b.getContractViolations().length, 2);
  assert.equal(b.getContractViolations()[0].rejected, true);
  assert.equal(b.getContractViolations()[1].rejected, false);
});

test("registerSchema supports custom validators, strict mode, telemetry reporting, and 50-item violation cap", () => {
  const telemetryCalls = [];
  const prevTelemetry = globalThis.__porticoTelemetry;
  globalThis.__porticoTelemetry = {
    recordError: (...args) => telemetryCalls.push(args),
  };

  try {
    const b = createReplayBus();
    b.registerSchema("desk.order_ticket", (payload) => {
      if (!payload || typeof payload !== "object") return "payload must be an object";
      const errs = [];
      if (typeof payload.qty !== "number" || payload.qty <= 0) errs.push("qty must be > 0");
      if (payload.side !== "buy" && payload.side !== "sell") errs.push("side must be buy|sell");
      return errs.length > 0 ? errs : true;
    });

    const received = [];
    b.subscribe("desk.order_ticket", (ev) => received.push(ev.payload));

    // Valid custom payload
    assert.notEqual(b.publish("desk.order_ticket", { qty: 100, side: "buy" }), null);
    assert.equal(received.length, 1);
    assert.equal(telemetryCalls.length, 0);

    // Invalid custom payload with strict: true is rejected
    const strictRes = b.publish(
      "desk.order_ticket",
      { qty: -5, side: "hold" },
      { strict: true, channel: "desk-a", source: "ticket" },
    );
    assert.equal(strictRes, null);
    assert.equal(received.length, 1);
    assert.deepEqual(b.getLast("desk.order_ticket"), {
      ...b.getLast("desk.order_ticket"),
      payload: { qty: 100, side: "buy" },
    });
    assert.equal(telemetryCalls.length, 1);
    assert.equal(telemetryCalls[0][0], "portico-bus");
    assert.equal(telemetryCalls[0][1], "ERR_BUS_CONTRACT");
    assert.match(telemetryCalls[0][2], /desk\.order_ticket/);

    // Invalid custom payload without strict logs violation but still delivers
    const laxRes = b.publish("desk.order_ticket", { qty: 0, side: "buy" });
    assert.notEqual(laxRes, null);
    assert.equal(received.length, 2);

    // Violations cap at 50 entries
    for (let i = 0; i < 60; i += 1) {
      b.publish("desk.order_ticket", { qty: -i, side: "bad" }, { strict: true });
    }
    const violations = b.getContractViolations();
    assert.equal(violations.length, 50);
    // Defensive copy check
    violations[0].errors.push("mutated");
    assert.equal(b.getContractViolations()[0].errors.includes("mutated"), false);
  } finally {
    if (prevTelemetry === undefined) {
      delete globalThis.__porticoTelemetry;
    } else {
      globalThis.__porticoTelemetry = prevTelemetry;
    }
  }
});

test("telemetry error inside recordError is safely swallowed during contract violation", () => {
  const prevTelemetry = globalThis.__porticoTelemetry;
  globalThis.__porticoTelemetry = {
    recordError: () => {
      throw new Error("telemetry offline");
    },
  };
  try {
    const b = createReplayBus();
    assert.doesNotThrow(() => {
      const res = b.publish("portico.event.v1.tenant_changed", { tenant: "" });
      assert.equal(res, null);
    });
    assert.equal(b.getContractViolations().length, 1);
  } finally {
    if (prevTelemetry === undefined) {
      delete globalThis.__porticoTelemetry;
    } else {
      globalThis.__porticoTelemetry = prevTelemetry;
    }
  }
});

test("resetForTenantSwitch wipes all previous tenant state and publishes portico.event.v1.tenant_changed on global", () => {
  const b = createReplayBus();
  b.publish("portico.event.v1.symbol_selected", { symbol: "AAPL" }, { channel: "global" });
  b.publish("portico.event.v1.symbol_selected", { symbol: "NVDA" }, { channel: "desk-a" });
  b.publish("private_notes", { note: "tenant-a secret" }, { channel: "desk-b" });

  const liveTenantEvents = [];
  b.subscribe("portico.event.v1.tenant_changed", (ev) => liveTenantEvents.push(ev));

  const switchEv = b.resetForTenantSwitch("tenant-beta");
  assert.equal(switchEv.topic, "portico.event.v1.tenant_changed");
  assert.equal(switchEv.channel, "global");
  assert.deepEqual(switchEv.payload, { tenant: "tenant-beta" });

  // Live subscriber was notified
  assert.equal(liveTenantEvents.length, 1);
  assert.deepEqual(liveTenantEvents[0].payload, { tenant: "tenant-beta" });

  // All previous tenant events across all channels are wiped
  assert.equal(b.getLast("portico.event.v1.symbol_selected", "global"), null);
  assert.equal(b.getLast("portico.event.v1.symbol_selected", "desk-a"), null);
  assert.equal(b.getLast("private_notes", "desk-b"), null);
  assert.equal(b.snapshot().length, 1);
  assert.equal(b.snapshot()[0].topic, "portico.event.v1.tenant_changed");

  // Late subscriber to old topic receives nothing, while late subscriber to tenant_changed gets replay
  const staleEvents = [];
  b.subscribe("portico.event.v1.symbol_selected", (ev) => staleEvents.push(ev), { channel: "*" });
  assert.equal(staleEvents.length, 0);

  const lateTenantEvents = [];
  b.subscribe("portico.event.v1.tenant_changed", (ev) => lateTenantEvents.push(ev));
  assert.equal(lateTenantEvents.length, 1);
  assert.equal(lateTenantEvents[0].replayed, true);
  assert.deepEqual(lateTenantEvents[0].payload, { tenant: "tenant-beta" });

  // Empty/falsy nextTenant falls back to "production"
  const fallbackEv = b.resetForTenantSwitch("");
  assert.deepEqual(fallbackEv.payload, { tenant: "production" });
});
