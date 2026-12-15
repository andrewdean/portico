import test from "node:test";
import assert from "node:assert/strict";

import {
  REDACTED,
  scrubUrl,
  scrubPayload,
  createTelemetryClient,
  initPortalTelemetry,
} from "./portico-telemetry.js";

test("scrubUrl redacts sensitive query params on absolute URLs while preserving path and safe params", () => {
  const raw =
    "https://alice:hunter2@portal.example.com/workspace?symbol=NVDA&zen=1&workspace=desk-a" +
    "&q=insider&query=abc&actor=alice&principal=alice&email=a@b.com&token=t1&secret=s1" +
    "&password=p1&Authorization=Bearer+xyz&key=k1&session=sess1&user=u1&impersonator=admin#panel";
  const scrubbed = scrubUrl(raw);

  assert.ok(scrubbed.startsWith("https://portal.example.com/workspace?"));
  assert.ok(!scrubbed.includes("hunter2"));
  assert.ok(!scrubbed.includes("alice:hunter2"));
  assert.ok(scrubbed.includes("symbol=NVDA"));
  assert.ok(scrubbed.includes("zen=1"));
  assert.ok(scrubbed.includes("workspace=desk-a"));
  assert.ok(scrubbed.endsWith("#panel"));

  const parsed = new URL(scrubbed);
  for (const key of [
    "q",
    "query",
    "actor",
    "principal",
    "email",
    "token",
    "secret",
    "password",
    "Authorization",
    "key",
    "session",
    "user",
    "impersonator",
  ]) {
    assert.equal(parsed.searchParams.get(key), REDACTED, `expected ${key} to be redacted`);
  }
  assert.equal(parsed.searchParams.get("symbol"), "NVDA");
  assert.equal(parsed.searchParams.get("zen"), "1");
  assert.equal(parsed.searchParams.get("workspace"), "desk-a");
});

test("scrubUrl handles relative URLs and caller-provided sensitiveKeys", () => {
  const rel1 = scrubUrl("/mfe/desk_brief/fragment?principal=alice&symbol=MSFT&account_id=999", [
    "account_id",
  ]);
  assert.equal(
    rel1,
    "/mfe/desk_brief/fragment?principal=[REDACTED]&symbol=MSFT&account_id=[REDACTED]",
  );

  const rel2 = scrubUrl("workspace/view?q=secret+term&zen=true");
  assert.equal(rel2, "workspace/view?q=[REDACTED]&zen=true");

  const queryOnly = scrubUrl("?token=xyz&workspace=ops");
  assert.equal(queryOnly, "?token=[REDACTED]&workspace=ops");

  assert.equal(scrubUrl("/workspace"), "/workspace");
  assert.equal(scrubUrl(""), "");
});

test("scrubPayload recursively redacts sensitive keys, nested URLs, and circular references", () => {
  const input = {
    kind: "render-slot",
    src: "/mfe/alerts?principal=alice&symbol=NVDA&token=abc",
    email: "alice@example.com",
    nested: {
      secret: "top-secret",
      safe: 42,
      list: [{ password: "pw", workspace: "desk-1" }],
    },
  };
  input.self = input;

  const out = scrubPayload(input);
  assert.equal(out.kind, "render-slot");
  assert.equal(out.src, "/mfe/alerts?principal=[REDACTED]&symbol=NVDA&token=[REDACTED]");
  assert.equal(out.email, REDACTED);
  assert.equal(out.nested.secret, REDACTED);
  assert.equal(out.nested.safe, 42);
  assert.equal(out.nested.list[0].password, REDACTED);
  assert.equal(out.nested.list[0].workspace, "desk-1");
  assert.equal(out.self, "[Circular]");
});

test("ring buffer caps buffered events at maxBuffer and tracks droppedCount", () => {
  const batches = [];
  const client = createTelemetryClient({
    maxBuffer: 3,
    transport: (payload) => batches.push(payload),
    pageUrl: "https://portal.example.com/workspace?principal=alice&symbol=NVDA",
  });

  client.recordMount("w1", 10);
  client.recordMount("w2", 20);
  client.recordMount("w3", 30);
  client.recordMount("w4", 40);
  client.recordMount("w5", 50);

  const statsBefore = client.getStats();
  assert.equal(statsBefore.buffered, 3);
  assert.equal(statsBefore.droppedCount, 2);
  assert.equal(statsBefore.flushedCount, 0);

  client.flush();
  assert.equal(batches.length, 1);
  assert.deepEqual(
    batches[0].events.map((e) => e.widgetId),
    ["w3", "w4", "w5"],
  );
  assert.equal(
    batches[0].page,
    "https://portal.example.com/workspace?principal=[REDACTED]&symbol=NVDA",
  );

  const statsAfter = client.getStats();
  assert.equal(statsAfter.buffered, 0);
  assert.equal(statsAfter.flushedCount, 3);
  assert.equal(statsAfter.droppedCount, 2);
});

test("recordMount, recordError, recordLongTask, and recordInteraction clamp durations and aggregate widget stats", () => {
  const sent = [];
  const client = createTelemetryClient({
    transport: (payload) => sent.push(payload),
  });

  client.recordMount("orders-slot", 10, { src: "/mfe/orders?principal=bob&symbol=NVDA" });
  client.recordMount("orders-slot", 30);
  client.recordMount("orders-slot", -50); // clamped to 0
  client.recordMount("orders-slot", Number.NaN); // clamped to 0
  client.recordError("orders-slot", "ERR_SLOT_TIMEOUT", "Timed out", { token: "leak" });
  client.recordLongTask(125, "script", { user: "bob" });
  client.recordInteraction("click", -5, { workspace: "desk-a" });

  const stats = client.getStats();
  assert.equal(stats.buffered, 7);
  assert.deepEqual(stats.widgets["orders-slot"], {
    mounts: 4,
    avgMountMs: 10, // (10 + 30 + 0 + 0) / 4
    maxMountMs: 30,
    errors: 1,
  });

  client.flush();
  const events = sent[0].events;
  assert.equal(events[0].kind, "mount");
  assert.equal(events[0].meta.src, "/mfe/orders?principal=[REDACTED]&symbol=NVDA");
  assert.equal(events[2].durationMs, 0);
  assert.equal(events[3].durationMs, 0);
  assert.equal(events[4].kind, "error");
  assert.equal(events[4].code, "ERR_SLOT_TIMEOUT");
  assert.equal(events[4].meta.token, REDACTED);
  assert.equal(events[5].kind, "long_task");
  assert.equal(events[5].durationMs, 125);
  assert.equal(events[5].attribution, "script");
  assert.equal(events[5].meta.user, REDACTED);
  assert.equal(events[6].kind, "interaction");
  assert.equal(events[6].name, "click");
  assert.equal(events[6].durationMs, 0);
  assert.equal(events[6].meta.workspace, "desk-a");
});

test("flush dispatches via navigator.sendBeacon when available", async () => {
  const beaconCalls = [];
  const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    writable: true,
    value: {
      sendBeacon(url, body) {
        beaconCalls.push({ url, body });
        return true;
      },
    },
  });

  try {
    const client = createTelemetryClient({
      endpoint: "/api/telemetry/rum",
      pageUrl: "/workspace?symbol=NVDA&email=a@b.com",
    });
    client.recordMount("ticker", 12.5);
    const res = client.flush();

    assert.equal(res.flushed, 1);
    assert.equal(res.transport, "beacon");
    assert.equal(beaconCalls.length, 1);
    assert.equal(beaconCalls[0].url, "/api/telemetry/rum");

    const rawText =
      typeof beaconCalls[0].body === "string"
        ? beaconCalls[0].body
        : await beaconCalls[0].body.text();
    const parsed = JSON.parse(rawText);
    assert.equal(parsed.page, "/workspace?symbol=NVDA&email=[REDACTED]");
    assert.equal(parsed.events.length, 1);
    assert.equal(parsed.events[0].widgetId, "ticker");
    assert.equal(typeof parsed.sentAt, "number");
  } finally {
    if (prevNavDesc) {
      Object.defineProperty(globalThis, "navigator", prevNavDesc);
    } else {
      delete globalThis.navigator;
    }
  }
});

test("flush falls back to fetch with keepalive: true when sendBeacon is absent or returns false", () => {
  const fetchCalls = [];
  const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const prevFetchDesc = Object.getOwnPropertyDescriptor(globalThis, "fetch");

  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    writable: true,
    value: {
      sendBeacon() {
        return false; // Simulate queue full -> must fall back to fetch
      },
    },
  });
  Object.defineProperty(globalThis, "fetch", {
    configurable: true,
    writable: true,
    value(url, init) {
      fetchCalls.push({ url, init });
      return Promise.resolve({ ok: true });
    },
  });

  try {
    const client = createTelemetryClient({
      endpoint: "/api/telemetry/rum",
      pageUrl: "/workspace?token=secret&zen=1",
    });
    client.recordError("risk-panel", "ERR_SLOT_HTTP_503", "Unavailable");
    const res = client.flush();

    assert.equal(res.flushed, 1);
    assert.equal(res.transport, "fetch");
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "/api/telemetry/rum");
    assert.equal(fetchCalls[0].init.method, "POST");
    assert.equal(fetchCalls[0].init.keepalive, true);
    assert.equal(fetchCalls[0].init.headers["content-type"], "application/json");

    const parsed = JSON.parse(fetchCalls[0].init.body);
    assert.equal(parsed.page, "/workspace?token=[REDACTED]&zen=1");
    assert.equal(parsed.events[0].code, "ERR_SLOT_HTTP_503");
  } finally {
    if (prevNavDesc) {
      Object.defineProperty(globalThis, "navigator", prevNavDesc);
    } else {
      delete globalThis.navigator;
    }
    if (prevFetchDesc) {
      Object.defineProperty(globalThis, "fetch", prevFetchDesc);
    } else {
      delete globalThis.fetch;
    }
  }
});

test("initPortalTelemetry wires globalThis.__porticoTelemetry and start/stop lifecycle works cleanly in Node", () => {
  const prev = globalThis.__porticoTelemetry;
  const client = initPortalTelemetry({ flushIntervalMs: 60000 });
  try {
    assert.equal(globalThis.__porticoTelemetry, client);
    client.recordMount("shell", 4);
    assert.equal(client.getStats().buffered, 1);
  } finally {
    client.stop();
    if (prev === undefined) {
      delete globalThis.__porticoTelemetry;
    } else {
      globalThis.__porticoTelemetry = prev;
    }
  }
});
