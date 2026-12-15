import test from "node:test";
import assert from "node:assert/strict";

import * as jsBus from "./portico-arrow-bus.js";
import {
  OP_SCHEMA,
  OP_ADD,
  OP_UPSERT,
  OP_REMOVE,
  OP_PAGE,
  encodeArrowFrame,
  decodeArrowFrame,
  subscriptionKey,
  buildFlightWsUrl,
  ArrowDataBus,
  arrowBus,
  subscribeArrow,
  requestArrowPage,
  unsubscribeArrow,
  arrowBusStats,
} from "./portico-arrow-bus.js";

class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;

  constructor(url, { initialReadyState = MockWebSocket.OPEN } = {}) {
    this.url = url;
    this.readyState = initialReadyState;
    this.binaryType = "blob";
    this.sent = [];
    this.closed = false;
    this.closeArgs = null;
    this.onopen = null;
    this.onmessage = null;
    this.onerror = null;
    this.onclose = null;
  }

  send(data) {
    this.sent.push(data);
  }

  close(code = 1000, reason = "") {
    this.closed = true;
    this.closeArgs = { code, reason };
    this.readyState = MockWebSocket.CLOSED;
  }

  // Test helpers simulating server-to-client events:
  emitOpen() {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.({});
  }

  emitBinary(bytes) {
    const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    this.onmessage?.({ data: ab });
  }

  emitText(objOrString) {
    const text = typeof objOrString === "string" ? objOrString : JSON.stringify(objOrString);
    this.onmessage?.({ data: text });
  }

  emitError(message = "socket boom") {
    this.onerror?.({ message });
  }

  emitServerClose(code, reason = "", wasClean = true) {
    this.readyState = MockWebSocket.CLOSED;
    this.closed = true;
    this.onclose?.({ code, reason, wasClean });
  }
}

test("encodeArrowFrame / decodeArrowFrame round-trip all 5 opcodes with little-endian u32 Page reqId", () => {
  const schemaPayload = new Uint8Array([0xaa, 0xbb, 0xcc]);
  const schemaWire = encodeArrowFrame({ kind: "schema", payload: schemaPayload });
  assert.equal(schemaWire[0], OP_SCHEMA);
  assert.deepEqual(schemaWire, new Uint8Array([0x00, 0xaa, 0xbb, 0xcc]));
  const schemaDecoded = decodeArrowFrame(schemaWire);
  assert.equal(schemaDecoded.kind, "schema");
  assert.deepEqual(schemaDecoded.payload, schemaPayload);
  // Zero-copy subarray check: shares exact backing ArrayBuffer
  assert.equal(schemaDecoded.payload.buffer, schemaWire.buffer);
  assert.equal(schemaDecoded.payload.byteOffset, 1);

  const batchCases = [
    { op: "add", opcode: OP_ADD, bytes: new Uint8Array([1, 2, 3, 4]) },
    { op: "upsert", opcode: OP_UPSERT, bytes: new Uint8Array([5, 6]) },
    { op: "remove", opcode: OP_REMOVE, bytes: new Uint8Array([7, 8, 9]) },
  ];
  for (const tc of batchCases) {
    const wire = encodeArrowFrame({ kind: "batch", op: tc.op, payload: tc.bytes });
    assert.equal(wire[0], tc.opcode);
    const decoded = decodeArrowFrame(wire);
    assert.equal(decoded.kind, "batch");
    assert.equal(decoded.op, tc.op);
    assert.deepEqual(decoded.payload, tc.bytes);
    assert.equal(decoded.payload.buffer, wire.buffer);
  }

  // Page frame: 0x04 + little-endian u32 reqId (matching roc-axum-arrow/host/src/flight_ws.rs:183)
  const reqId = 0x01020304;
  const pagePayload = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
  const pageWire = encodeArrowFrame({ kind: "page", reqId, payload: pagePayload });
  assert.deepEqual(
    pageWire,
    new Uint8Array([OP_PAGE, 0x04, 0x03, 0x02, 0x01, 0xde, 0xad, 0xbe, 0xef]),
  );
  const pageDecoded = decodeArrowFrame(pageWire);
  assert.equal(pageDecoded.kind, "page");
  assert.equal(pageDecoded.reqId, reqId);
  assert.deepEqual(pageDecoded.payload, pagePayload);
  assert.equal(pageDecoded.payload.buffer, pageWire.buffer);
  assert.equal(pageDecoded.payload.byteOffset, 5);

  // Max u32 + empty payload (valid per flight_ws.rs send_page(req_id, None))
  const emptyPageWire = encodeArrowFrame({
    kind: "page",
    reqId: 0xffffffff,
    payload: new Uint8Array(0),
  });
  assert.equal(emptyPageWire.byteLength, 5);
  const emptyPageDecoded = decodeArrowFrame(emptyPageWire);
  assert.equal(emptyPageDecoded.kind, "page");
  assert.equal(emptyPageDecoded.reqId, 0xffffffff);
  assert.equal(emptyPageDecoded.payload.byteLength, 0);

  // Non-zero byteOffset slice into a larger buffer decodes little-endian reqId accurately
  const padded = new Uint8Array(16);
  padded.set(pageWire, 3);
  const subView = padded.subarray(3, 3 + pageWire.byteLength);
  const subDecoded = decodeArrowFrame(subView);
  assert.equal(subDecoded.kind, "page");
  assert.equal(subDecoded.reqId, reqId);
  assert.deepEqual(subDecoded.payload, pagePayload);
});

test("decodeArrowFrame and encodeArrowFrame reject malformed frames cleanly", () => {
  assert.throws(() => decodeArrowFrame(new Uint8Array(0)), RangeError);
  assert.throws(() => decodeArrowFrame(new Uint8Array([OP_PAGE])), RangeError);
  assert.throws(() => decodeArrowFrame(new Uint8Array([OP_PAGE, 1, 2, 3])), RangeError);
  assert.throws(() => decodeArrowFrame(new Uint8Array([0x05, 1, 2])), RangeError);
  assert.throws(() => decodeArrowFrame(new Uint8Array([0xff])), RangeError);
  assert.throws(() => decodeArrowFrame("not-bytes"), TypeError);

  assert.throws(
    () => encodeArrowFrame({ kind: "page", reqId: -1, payload: new Uint8Array(0) }),
    RangeError,
  );
  assert.throws(
    () => encodeArrowFrame({ kind: "page", reqId: 0x1_0000_0000, payload: new Uint8Array(0) }),
    RangeError,
  );
  assert.throws(
    () => encodeArrowFrame({ kind: "batch", op: "truncate", payload: new Uint8Array(0) }),
    RangeError,
  );
  assert.throws(
    () => encodeArrowFrame({ kind: "unknown", payload: new Uint8Array(0) }),
    RangeError,
  );
});

test("subscriptionKey is canonical across key order, defaults, and snake_case aliases", () => {
  const k1 = subscriptionKey({
    endpoint: "/ws/flight",
    ticket: "tok-123",
    mode: "aggregate",
    groupBy: "venue",
    valueCol: "notional",
    live: false,
  });
  const k2 = subscriptionKey({
    mode: "aggregate",
    ticket: "tok-123",
    value_col: "notional",
    group_by: "venue",
    priceCol: "",
  });
  assert.equal(k1, k2);

  const kLive = subscriptionKey({
    endpoint: "/ws/flight",
    ticket: "tok-123",
    mode: "aggregate",
    groupBy: "venue",
    valueCol: "notional",
    live: true,
  });
  assert.notEqual(k1, kLive);

  const url = buildFlightWsUrl({
    endpoint: "wss://portal.example/mfe/markets/ws/flight",
    ticket: "a/b+c",
    mode: "aggregate",
    groupBy: "venue",
    valueCol: "notional",
    live: true,
  });
  assert.equal(
    url,
    "wss://portal.example/mfe/markets/ws/flight?ticket=a%2Fb%2Bc&mode=aggregate&group_by=venue&value_col=notional&live=true",
  );
});

test("ArrowDataBus deduplicates identical subscriptions, replays cached Schema, fans out zero-copy, and ref-counts close", () => {
  const sockets = [];
  let decodeCalls = 0;
  const bus = new ArrowDataBus({
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      sockets.push(ws);
      return ws;
    },
    decoder: (frame, schemaPayload) => {
      decodeCalls += 1;
      return {
        tag: frame.kind,
        len: frame.payload.byteLength,
        hasSchema: schemaPayload !== null,
      };
    },
  });

  const spec = { endpoint: "ws://localhost:3000/ws/flight", ticket: "tkt-shared", mode: "paged" };
  const sub1Frames = [];
  const sub1Controls = [];
  const h1 = bus.subscribe(spec, {
    onFrame: (f) => sub1Frames.push(f),
    onControl: (m) => sub1Controls.push(m),
  });

  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].binaryType, "arraybuffer");
  assert.deepEqual(bus.stats(), { activeConnections: 1, totalSubscribers: 1 });

  // Server sends Schema + Ready control before Subscriber 2 joins
  const schemaBytes = new Uint8Array([10, 20, 30, 40]);
  sockets[0].emitBinary(encodeArrowFrame({ kind: "schema", payload: schemaBytes }));
  sockets[0].emitText({ type: "ready", totalRows: 1000, queryMs: 1.5, live: false });

  assert.equal(sub1Frames.length, 1);
  assert.equal(sub1Frames[0].kind, "schema");
  assert.equal(decodeCalls, 1);
  assert.equal(sub1Controls.length, 1);
  assert.equal(sub1Controls[0].type, "ready");

  // Late Subscriber 2 joins identical (endpoint, ticket, mode) -> reuses exact same WebSocket!
  const sub2Frames = [];
  const sub2Controls = [];
  const h2 = bus.subscribe(spec, {
    onFrame: (f) => sub2Frames.push(f),
    onControl: (m) => sub2Controls.push(m),
  });

  assert.equal(sockets.length, 1, "must NOT open a duplicate WebSocket");
  assert.deepEqual(bus.stats(), { activeConnections: 1, totalSubscribers: 2 });

  // Late subscriber immediately receives cached Schema (zero-copy exact same Uint8Array!) + cached control
  assert.equal(sub2Frames.length, 1);
  assert.equal(sub2Frames[0].kind, "schema");
  assert.equal(sub2Frames[0].payload, sub1Frames[0].payload, "cached Schema payload must be zero-copy ===");
  assert.equal(sub2Frames[0].decoded, sub1Frames[0].decoded, "decoded schema must be shared ===");
  assert.equal(decodeCalls, 1, "must NOT re-decode cached Schema for late subscriber");
  assert.equal(sub2Controls.length, 1);
  assert.equal(sub2Controls[0].totalRows, 1000);

  // Server sends Add + Upsert + Remove batches -> decoded ONCE, exact same Uint8Array reference fanned out!
  sockets[0].emitBinary(encodeArrowFrame({ kind: "batch", op: "add", payload: new Uint8Array([1, 2]) }));
  sockets[0].emitBinary(encodeArrowFrame({ kind: "batch", op: "upsert", payload: new Uint8Array([3, 4]) }));
  sockets[0].emitBinary(encodeArrowFrame({ kind: "batch", op: "remove", payload: new Uint8Array([5]) }));

  assert.equal(decodeCalls, 4, "each incoming binary frame decoded once total");
  assert.equal(sub1Frames.length, 4);
  assert.equal(sub2Frames.length, 4);

  for (let i = 1; i < 4; i++) {
    assert.equal(sub1Frames[i], sub2Frames[i], `frame[${i}] object shared`);
    assert.equal(
      sub1Frames[i].payload,
      sub2Frames[i].payload,
      `frame[${i}] Uint8Array payload must be zero-copy ===`,
    );
    assert.equal(sub1Frames[i].decoded, sub2Frames[i].decoded, `frame[${i}] decoded ref shared`);
  }

  // Unsubscribe 1st subscriber -> socket stays OPEN (idempotent double unsubscribe too)
  h1.unsubscribe();
  h1.unsubscribe();
  assert.equal(sockets[0].closed, false, "socket must stay open while 1 subscriber remains");
  assert.deepEqual(bus.stats(), { activeConnections: 1, totalSubscribers: 1 });
  assert.equal(h1.isActive(), false);
  assert.equal(h2.isActive(), true);

  // Subsequent batch goes ONLY to subscriber 2
  sockets[0].emitBinary(encodeArrowFrame({ kind: "batch", op: "upsert", payload: new Uint8Array([9]) }));
  assert.equal(sub1Frames.length, 4);
  assert.equal(sub2Frames.length, 5);

  // Unsubscribe 2nd (last) subscriber -> socket closes cleanly!
  h2.unsubscribe();
  assert.equal(sockets[0].closed, true, "socket must close when last subscriber unsubscribes");
  assert.deepEqual(sockets[0].closeArgs, { code: 1000, reason: "unsubscribed" });
  assert.deepEqual(bus.stats(), { activeConnections: 0, totalSubscribers: 0 });
});

test("Distinct modes open separate sockets and requestPage routes matching 0x04 Page(reqId) frames", () => {
  const sockets = [];
  const bus = new ArrowDataBus({
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      sockets.push(ws);
      return ws;
    },
  });

  const pagedAFrames = [];
  const pagedBFrames = [];
  const aggFrames = [];

  const hPagedA = bus.subscribe(
    { endpoint: "/ws/flight", ticket: "tkt-1", mode: "paged" },
    { onFrame: (f) => pagedAFrames.push(f) },
  );
  const hPagedB = bus.subscribe(
    { endpoint: "/ws/flight", ticket: "tkt-1", mode: "paged" },
    { onFrame: (f) => pagedBFrames.push(f) },
  );
  const hAgg = bus.subscribe(
    {
      endpoint: "/ws/flight",
      ticket: "tkt-1",
      mode: "aggregate",
      groupBy: "venue",
      valueCol: "notional",
    },
    { onFrame: (f) => aggFrames.push(f) },
  );

  assert.equal(sockets.length, 2, "paged and aggregate modes must open separate sockets");
  assert.match(sockets[0].url, /mode=paged/);
  assert.match(sockets[1].url, /mode=aggregate&group_by=venue&value_col=notional/);
  assert.deepEqual(bus.stats(), { activeConnections: 2, totalSubscribers: 3 });

  // Request pages from two subscribers sharing the paged socket
  const directPagesA = [];
  const reqIdA = hPagedA.requestPage(0, 50, (f) => directPagesA.push(f));
  const reqIdB = hPagedB.requestPage(50, 100);

  assert.equal(sockets[0].sent.length, 2);
  assert.deepEqual(JSON.parse(sockets[0].sent[0]), { reqId: reqIdA, start: 0, end: 50 });
  assert.deepEqual(JSON.parse(sockets[0].sent[1]), { reqId: reqIdB, start: 50, end: 100 });

  // Server replies out-of-order: reqIdB first, then reqIdA
  const payloadB = new Uint8Array([0xb1, 0xb2]);
  const payloadA = new Uint8Array([0xa1, 0xa2, 0xa3]);
  sockets[0].emitBinary(encodeArrowFrame({ kind: "page", reqId: reqIdB, payload: payloadB }));
  sockets[0].emitBinary(encodeArrowFrame({ kind: "page", reqId: reqIdA, payload: payloadA }));

  assert.equal(pagedAFrames.length, 1);
  assert.equal(pagedAFrames[0].kind, "page");
  assert.equal(pagedAFrames[0].reqId, reqIdA);
  assert.deepEqual(pagedAFrames[0].payload, payloadA);
  assert.equal(directPagesA.length, 1);
  assert.equal(directPagesA[0], pagedAFrames[0]);

  assert.equal(pagedBFrames.length, 1);
  assert.equal(pagedBFrames[0].kind, "page");
  assert.equal(pagedBFrames[0].reqId, reqIdB);
  assert.deepEqual(pagedBFrames[0].payload, payloadB);

  // Aggregate socket remains isolated
  assert.equal(aggFrames.length, 0);

  hPagedA.unsubscribe();
  hPagedB.unsubscribe();
  hAgg.unsubscribe();
  assert.deepEqual(bus.stats(), { activeConnections: 0, totalSubscribers: 0 });
});

test("requestPage queues while CONNECTING and flushes on open", () => {
  const sockets = [];
  const bus = new ArrowDataBus({
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url, { initialReadyState: MockWebSocket.CONNECTING });
      sockets.push(ws);
      return ws;
    },
  });

  let opened = 0;
  const handle = bus.subscribe(
    { endpoint: "/ws/flight", ticket: "tkt-q", mode: "paged" },
    { onOpen: () => { opened += 1; } },
  );

  const reqId = handle.requestPage(0, 25);
  assert.equal(sockets[0].sent.length, 0, "should queue until WebSocket opens");

  sockets[0].emitOpen();
  assert.equal(opened, 1);
  assert.equal(sockets[0].sent.length, 1);
  assert.deepEqual(JSON.parse(sockets[0].sent[0]), { reqId, start: 0, end: 25 });

  handle.unsubscribe();
});

test("Error text control frames and 4403 revocation/forbidden closes propagate to ALL subscribers on that key", () => {
  const sockets = [];
  const bus = new ArrowDataBus({
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      sockets.push(ws);
      return ws;
    },
  });

  const spec = { endpoint: "/ws/flight", ticket: "tkt-sec", mode: "aggregate", groupBy: "venue" };
  const errs1 = [];
  const errs2 = [];
  const closes1 = [];
  const closes2 = [];
  const ctrls1 = [];

  const h1 = bus.subscribe(spec, {
    onControl: (m) => ctrls1.push(m),
    onError: (e) => errs1.push(e),
    onClose: (c) => closes1.push(c),
  });
  const h2 = bus.subscribe(spec, {
    onError: (e) => errs2.push(e),
    onClose: (c) => closes2.push(c),
  });

  // 1. JSON control frames: meta + error
  sockets[0].emitText({ type: "meta", dataset: "caspian.trades", rows: 500 });
  assert.equal(ctrls1.length, 1);
  assert.equal(ctrls1[0].type, "meta");

  sockets[0].emitText({
    type: "error",
    code: "ERR_MODE_FORBIDDEN",
    message: "Aggregate mode denied by Cedar policy",
  });
  assert.equal(errs1.length, 1);
  assert.equal(errs2.length, 1);
  assert.equal(errs1[0].kind, "server");
  assert.equal(errs1[0].code, "ERR_MODE_FORBIDDEN");
  assert.equal(errs1[0].forbidden, true);
  assert.equal(errs2[0].code, "ERR_MODE_FORBIDDEN");

  // 2. Malformed binary frame propagates ERR_MALFORMED_FRAME to both subscribers
  sockets[0].emitBinary(new Uint8Array([OP_PAGE, 0x01, 0x02]));
  assert.equal(errs1.length, 2);
  assert.equal(errs2.length, 2);
  assert.equal(errs1[1].code, "ERR_MALFORMED_FRAME");
  assert.equal(errs2[1].code, "ERR_MALFORMED_FRAME");

  // 3. Server closes with 4403 + ERR_DELEGATION_REVOKED -> propagates to ALL subscribers & evicts socket
  sockets[0].emitServerClose(4403, "ERR_DELEGATION_REVOKED: OBO delegation revoked", true);

  assert.equal(errs1.length, 3);
  assert.equal(errs2.length, 3);
  assert.equal(errs1[2].kind, "close");
  assert.equal(errs1[2].code, "ERR_DELEGATION_REVOKED");
  assert.equal(errs1[2].closeCode, 4403);
  assert.equal(errs1[2].revoked, true);
  assert.equal(errs1[2].forbidden, true);
  assert.equal(errs2[2].code, "ERR_DELEGATION_REVOKED");

  assert.equal(closes1.length, 1);
  assert.equal(closes2.length, 1);
  assert.equal(closes1[0].code, 4403);

  assert.equal(h1.isActive(), false);
  assert.equal(h2.isActive(), false);
  assert.deepEqual(bus.stats(), { activeConnections: 0, totalSubscribers: 0 });
});

test("Default arrowBus singleton and pure-Roc extern convenience functions work end-to-end", () => {
  const prevWs = globalThis.WebSocket;
  const sockets = [];
  globalThis.WebSocket = class extends MockWebSocket {
    constructor(url) {
      super(url);
      sockets.push(this);
    }
  };

  try {
    arrowBus.closeAll();
    assert.deepEqual(arrowBusStats(), { activeConnections: 0, totalSubscribers: 0 });

    const framesA = [];
    const framesB = [];
    const errorsA = [];

    const spec = { endpoint: "/ws/flight", ticket: "tkt-singleton", mode: "paged" };
    const handleA = subscribeArrow(spec, (f) => framesA.push(f), (e) => errorsA.push(e));
    const handleB = subscribeArrow(spec, (f) => framesB.push(f));

    assert.equal(sockets.length, 1);
    assert.deepEqual(arrowBusStats(), { activeConnections: 1, totalSubscribers: 2 });

    const reqId = requestArrowPage(handleA, 0, 50);
    assert.deepEqual(JSON.parse(sockets[0].sent[0]), { reqId, start: 0, end: 50 });

    const pageBytes = new Uint8Array([1, 2, 3]);
    sockets[0].emitBinary(encodeArrowFrame({ kind: "page", reqId, payload: pageBytes }));
    assert.equal(framesA.length, 1);
    assert.equal(framesA[0].reqId, reqId);
    assert.deepEqual(framesA[0].payload, pageBytes);
    assert.equal(framesB.length, 0);

    unsubscribeArrow(handleA);
    assert.deepEqual(arrowBusStats(), { activeConnections: 1, totalSubscribers: 1 });
    unsubscribeArrow(handleB);
    assert.deepEqual(arrowBusStats(), { activeConnections: 0, totalSubscribers: 0 });
    assert.equal(sockets[0].closed, true);
    assert.equal(errorsA.length, 0);
  } finally {
    arrowBus.closeAll();
    globalThis.WebSocket = prevWs;
  }
});

test("isArrowIpcPayload and setArrowIpcDecoder decode binary 0xFFFFFFFF Arrow IPC frames for pure Roc", () => {
  assert.equal(jsBus.isArrowIpcPayload(new Uint8Array([0xff, 0xff, 0xff, 0xff, 0x10])), true);
  assert.equal(jsBus.isArrowIpcPayload(new Uint8Array([0x7b, 0x7d])), false);

  const prevWs = globalThis.WebSocket;
  const sockets = [];
  globalThis.WebSocket = class extends MockWebSocket {
    constructor(url) {
      super(url);
      sockets.push(this);
    }
  };

  try {
    arrowBus.closeAll();
    jsBus.setArrowIpcDecoder((input) => {
      const isBatch = Array.isArray(input);
      return {
        numRows: isBatch ? 2 : 0,
        schema: {
          fields: [{ name: "symbol", type: "Utf8" }, { name: "qty", type: "Int64" }],
          metadata: new Map([["portico.dataset", "caspian.trades"], ["portico.total_rows", "10"]]),
        },
        getChildAt: (idx) => ({
          get: (row) => (idx === 0 ? ["AAPL", "NVDA"][row] : [1800n, 600n][row]),
        }),
      };
    });

    const received = [];
    const handle = jsBus.subscribeArrowJson(
      "/mfe/markets/ws/flight",
      "paged",
      "tkt-arrow-ipc",
      (frameJson) => received.push(JSON.parse(frameJson)),
    );

    const schemaMagic = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0x01, 0x02]);
    const batchMagic = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0x03, 0x04]);
    sockets[0].emitBinary(encodeArrowFrame({ kind: "schema", payload: schemaMagic }));
    sockets[0].emitBinary(encodeArrowFrame({ kind: "batch", op: "add", payload: batchMagic }));

    assert.equal(received.length, 2);
    assert.equal(received[0].arrowIpc, true);
    const schemaObj = JSON.parse(received[0].payloadText);
    assert.equal(schemaObj.protocol, "apache-arrow-ipc-v1");
    assert.deepEqual(schemaObj.columns, ["symbol", "qty"]);
    assert.equal(schemaObj.total_rows, 10);

    const batchObj = JSON.parse(received[1].payloadText);
    assert.equal(batchObj.protocol, "apache-arrow-ipc-v1");
    assert.deepEqual(batchObj.rows, [
      { symbol: "AAPL", qty: 1800 },
      { symbol: "NVDA", qty: 600 },
    ]);

    unsubscribeArrow(handle);
  } finally {
    jsBus.setArrowIpcDecoder(null);
    arrowBus.closeAll();
    globalThis.WebSocket = prevWs;
  }
});

test("portico-arrow-bus.ts and portico-arrow-bus.js export identical runtime symbols", async () => {
  const tsBus = await import("./portico-arrow-bus.ts");
  assert.deepEqual(Object.keys(tsBus).sort(), Object.keys(jsBus).sort());
});
