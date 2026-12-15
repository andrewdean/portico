import test from "node:test";
import assert from "node:assert/strict";

import {
  createOfflineQueue,
  initOfflineQueue,
  DEFAULT_STORAGE_KEY,
} from "./portico-offline-queue.js";

function createMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    },
    _dump() {
      return Object.fromEntries(map.entries());
    },
  };
}

test("enqueue persists items to storage and rehydrates cleanly across reloads", () => {
  const storage = createMemoryStorage();
  const changes = [];

  const q1 = createOfflineQueue({
    storage,
    isOnline: () => false,
    onChange: (st) => changes.push(st),
  });

  assert.equal(q1.size(), 0);
  assert.equal(q1.peek(), null);

  const item1 = q1.enqueue({
    url: "/api/orders",
    method: "post",
    headers: { "X-Idempotency-Key": "k1" },
    body: JSON.stringify({ symbol: "NVDA", qty: 10 }),
    label: "Buy 10 NVDA",
  });
  const item2 = q1.enqueue({
    url: "/api/watchlist",
    method: "PUT",
    body: { symbols: ["AAPL", "NVDA"] },
    label: "Update watchlist",
  });

  assert.ok(item1.id);
  assert.equal(item1.method, "POST");
  assert.equal(item1.attempts, 0);
  assert.equal(typeof item1.enqueuedAt, "number");
  assert.equal(q1.size(), 2);
  assert.equal(q1.peek().id, item1.id);
  assert.equal(changes.length, 2);
  assert.equal(changes[1].pending, 2);
  assert.equal(changes[1].online, false);

  // Verify raw storage payload exists under default key
  const raw = storage.getItem(DEFAULT_STORAGE_KEY);
  assert.ok(raw);
  assert.equal(JSON.parse(raw).length, 2);

  // Simulate full page reload by creating a fresh queue pointing at same storage
  const q2 = createOfflineQueue({ storage, isOnline: () => true });
  assert.equal(q2.size(), 2);
  assert.deepEqual(
    q2.list().map((i) => [i.id, i.url, i.method, i.label, i.attempts]),
    [
      [item1.id, "/api/orders", "POST", "Buy 10 NVDA", 0],
      [item2.id, "/api/watchlist", "PUT", "Update watchlist", 0],
    ],
  );
  assert.equal(q2.status().online, true);
  assert.equal(q2.status().pending, 2);

  // Corrupt storage fails safely to empty queue
  const badStorage = createMemoryStorage({ [DEFAULT_STORAGE_KEY]: "{not-valid-json" });
  const q3 = createOfflineQueue({ storage: badStorage });
  assert.equal(q3.size(), 0);
});

test("executeOrQueue queues immediately while offline without invoking fetch", async () => {
  const storage = createMemoryStorage();
  let fetchCalls = 0;

  const q = createOfflineQueue({
    storage,
    isOnline: () => false,
    fetchImpl: async () => {
      fetchCalls += 1;
      return { ok: true, status: 200 };
    },
  });

  const result = await q.executeOrQueue({
    url: "/api/orders",
    method: "POST",
    body: JSON.stringify({ symbol: "MSFT", qty: 5 }),
    label: "Buy 5 MSFT",
  });

  assert.equal(fetchCalls, 0);
  assert.equal(result.queued, true);
  assert.equal(result.ok, false);
  assert.ok(result.id);
  assert.equal(q.size(), 1);
  assert.equal(q.peek().id, result.id);
});

test("executeOrQueue runs fetch when online and auto-queues on network throw", async () => {
  const storage = createMemoryStorage();
  let shouldThrow = false;
  const seenUrls = [];

  const q = createOfflineQueue({
    storage,
    isOnline: () => true,
    fetchImpl: async (url) => {
      seenUrls.push(url);
      if (shouldThrow) {
        throw new TypeError("Failed to fetch");
      }
      return { ok: true, status: 201 };
    },
  });

  const okRes = await q.executeOrQueue({
    url: "/api/orders/1",
    method: "POST",
    body: JSON.stringify({ qty: 1 }),
  });
  assert.equal(okRes.queued, false);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.status, 201);
  assert.equal(q.size(), 0);

  shouldThrow = true;
  const netErrRes = await q.executeOrQueue({
    url: "/api/orders/2",
    method: "POST",
    body: JSON.stringify({ qty: 2 }),
    label: "Order 2",
  });
  assert.equal(netErrRes.queued, true);
  assert.equal(netErrRes.ok, false);
  assert.ok(netErrRes.id);
  assert.equal(q.size(), 1);
  assert.equal(q.peek().url, "/api/orders/2");
  assert.match(q.status().lastError, /Failed to fetch/);
  assert.deepEqual(seenUrls, ["/api/orders/1", "/api/orders/2"]);
});

test("flush replays queued items sequentially in strict FIFO order on reconnect", async () => {
  const storage = createMemoryStorage();
  let online = false;
  const replayedOrder = [];
  const statusHistory = [];

  const q = createOfflineQueue({
    storage,
    isOnline: () => online,
    onChange: (st) => statusHistory.push({ syncing: st.syncing, pending: st.pending }),
    fetchImpl: async (url, init) => {
      replayedOrder.push({ url, method: init.method, body: init.body });
      return { ok: true, status: 200 };
    },
  });

  q.enqueue({ url: "/api/step/1", method: "POST", body: "one", label: "First" });
  q.enqueue({ url: "/api/step/2", method: "PUT", body: "two", label: "Second" });
  q.enqueue({ url: "/api/step/3", method: "DELETE", label: "Third" });

  // While offline, flush is a safe no-op
  const offlineRes = await q.flush();
  assert.deepEqual(offlineRes, { replayed: 0, failed: 0, remaining: 3 });
  assert.equal(replayedOrder.length, 0);

  // Reconnect and flush
  online = true;
  const res = await q.flush();
  assert.deepEqual(res, { replayed: 3, failed: 0, remaining: 0 });
  assert.deepEqual(replayedOrder, [
    { url: "/api/step/1", method: "POST", body: "one" },
    { url: "/api/step/2", method: "PUT", body: "two" },
    { url: "/api/step/3", method: "DELETE", body: undefined },
  ]);
  assert.equal(q.size(), 0);
  assert.equal(q.status().syncing, false);
  assert.equal(q.status().lastError, null);
  assert.equal(JSON.parse(storage.getItem(DEFAULT_STORAGE_KEY)).length, 0);
  assert.ok(statusHistory.some((s) => s.syncing === true));
  assert.equal(statusHistory[statusHistory.length - 1].syncing, false);
  assert.equal(statusHistory[statusHistory.length - 1].pending, 0);
});

test("mid-flush network drop stops replay and preserves remaining items for next reconnect", async () => {
  const storage = createMemoryStorage();
  let callCount = 0;
  let networkUp = true;
  const delivered = [];

  const q = createOfflineQueue({
    storage,
    isOnline: () => true,
    fetchImpl: async (url) => {
      callCount += 1;
      if (!networkUp || callCount === 2) {
        throw new TypeError("NetworkError when attempting to fetch resource");
      }
      delivered.push(url);
      return { ok: true, status: 200 };
    },
  });

  q.enqueue({ url: "/api/m/1", label: "M1" });
  q.enqueue({ url: "/api/m/2", label: "M2" });
  q.enqueue({ url: "/api/m/3", label: "M3" });

  // Item 1 succeeds, item 2 throws network error -> stops immediately, item 3 is NOT called yet
  const firstFlush = await q.flush();
  assert.deepEqual(firstFlush, { replayed: 1, failed: 0, remaining: 2 });
  assert.deepEqual(delivered, ["/api/m/1"]);
  assert.equal(callCount, 2);
  assert.deepEqual(
    q.list().map((i) => [i.url, i.attempts]),
    [
      ["/api/m/2", 0],
      ["/api/m/3", 0],
    ],
  );
  assert.match(q.status().lastError, /NetworkError/);

  // Next reconnect replays remaining items in FIFO order
  const secondFlush = await q.flush();
  assert.deepEqual(secondFlush, { replayed: 2, failed: 0, remaining: 0 });
  assert.deepEqual(delivered, ["/api/m/1", "/api/m/2", "/api/m/3"]);
  assert.equal(q.status().lastError, null);
});

test("HTTP 4xx/5xx increments attempts, continues to later items, and evicts at maxRetries", async () => {
  const storage = createMemoryStorage();
  const attemptsSeen = [];

  const q = createOfflineQueue({
    storage,
    maxRetries: 3,
    isOnline: () => true,
    fetchImpl: async (url) => {
      attemptsSeen.push(url);
      if (url === "/api/poison") {
        return { ok: false, status: 500, statusText: "Internal Server Error" };
      }
      return { ok: true, status: 200 };
    },
  });

  q.enqueue({ url: "/api/poison", label: "Bad payload" });
  q.enqueue({ url: "/api/healthy", label: "Good payload" });

  // Flush 1: poison fails (attempts=1), healthy still succeeds in same flush
  const r1 = await q.flush();
  assert.deepEqual(r1, { replayed: 1, failed: 1, remaining: 1 });
  assert.equal(q.peek().url, "/api/poison");
  assert.equal(q.peek().attempts, 1);
  assert.match(q.status().lastError, /HTTP 500 Internal Server Error/);

  // Flush 2: poison fails (attempts=2), still retained
  const r2 = await q.flush();
  assert.deepEqual(r2, { replayed: 0, failed: 1, remaining: 1 });
  assert.equal(q.peek().attempts, 2);

  // Flush 3: poison hits maxRetries (attempts=3) -> dead-letter evicted
  const r3 = await q.flush();
  assert.deepEqual(r3, { replayed: 0, failed: 1, remaining: 0 });
  assert.equal(q.size(), 0);
  assert.match(q.status().lastError, /HTTP 500/);
  assert.deepEqual(attemptsSeen, [
    "/api/poison",
    "/api/healthy",
    "/api/poison",
    "/api/poison",
  ]);
});

test("maxItems caps queue length by dropping oldest items", () => {
  const storage = createMemoryStorage();
  const q = createOfflineQueue({
    storage,
    maxItems: 3,
    isOnline: () => false,
  });

  for (let i = 1; i <= 5; i += 1) {
    q.enqueue({ url: `/api/item/${i}`, label: `Item ${i}` });
  }

  assert.equal(q.size(), 3);
  assert.deepEqual(
    q.list().map((item) => item.url),
    ["/api/item/3", "/api/item/4", "/api/item/5"],
  );
  assert.equal(q.peek().url, "/api/item/3");

  // Rehydration also respects maxItems
  const qReload = createOfflineQueue({ storage, maxItems: 2 });
  assert.deepEqual(
    qReload.list().map((item) => item.url),
    ["/api/item/4", "/api/item/5"],
  );
});

test("clear empties queue and persists, and start/stop safely handle Node and window events", async () => {
  const storage = createMemoryStorage();
  let online = false;
  const replayed = [];

  const q = createOfflineQueue({
    storage,
    isOnline: () => online,
    fetchImpl: async (url) => {
      replayed.push(url);
      return { ok: true, status: 200 };
    },
  });

  // Safe no-op in plain Node without globalThis.window
  assert.doesNotThrow(() => {
    q.start();
    q.stop();
  });

  q.enqueue({ url: "/api/a" });
  assert.equal(q.size(), 1);
  q.clear();
  assert.equal(q.size(), 0);
  assert.deepEqual(JSON.parse(storage.getItem(DEFAULT_STORAGE_KEY)), []);

  // Wire mock window online/offline target
  const mockWin = new EventTarget();
  const prevWin = globalThis.window;
  globalThis.window = mockWin;
  try {
    const initialized = initOfflineQueue({
      storage,
      isOnline: () => online,
      fetchImpl: async (url) => {
        replayed.push(url);
        return { ok: true, status: 200 };
      },
    });
    assert.equal(globalThis.__porticoOfflineQueue, initialized);

    initialized.enqueue({ url: "/api/reconnect-job" });
    online = true;
    mockWin.dispatchEvent(new Event("online"));

    // Allow microtask queue to finish flush
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(replayed, ["/api/reconnect-job"]);
    assert.equal(initialized.size(), 0);

    initialized.stop();
    // After stop, online event no longer auto-flushes
    initialized.enqueue({ url: "/api/after-stop" });
    mockWin.dispatchEvent(new Event("online"));
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(initialized.size(), 1);
  } finally {
    delete globalThis.__porticoOfflineQueue;
    if (prevWin === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWin;
    }
  }
});
