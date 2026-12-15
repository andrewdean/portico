// Zero-dependency browser Arrow IPC Data-Plane Bus (`@portico/arrow-bus`, .js).
// Aligns verbatim with `roc-axum-arrow/host/src/flight_ws.rs` binary WebSocket wire framing:
//   0x00 + payload                        -> Schema frame
//   0x01 + payload                        -> Batch (add)
//   0x02 + payload                        -> Batch (upsert)
//   0x03 + payload                        -> Batch (remove)
//   0x04 + little-endian u32 reqId + data -> Page response
//
// Deduplicates identical `(endpoint, ticket, mode, params)` WebSocket connections,
// replays the cached latest `0x00 Schema` frame to late subscribers, decodes each
// binary Arrow IPC frame at most once, and fans out zero-copy `Uint8Array` views
// (plus optional pluggable `decoder` results) to all subscribers on the key.

export const OP_SCHEMA = 0x00;
export const OP_ADD = 0x01;
export const OP_UPSERT = 0x02;
export const OP_REMOVE = 0x03;
export const OP_PAGE = 0x04;

const WS_CONNECTING = 0;
const WS_CLOSING = 2;
const WS_CLOSED = 3;

const ERR_CODE_RE = /\b(ERR_[A-Z0-9_]+)\b/;

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError("Arrow frame input must be a Uint8Array, ArrayBuffer, or ArrayBufferView");
}

/**
 * Encodes a typed `WsFrame` into the binary wire format expected by
 * `roc-axum-arrow/host/src/flight_ws.rs`:
 * - `0x00` + payload (`schema`)
 * - `0x01` + payload (`batch` / `add`)
 * - `0x02` + payload (`batch` / `upsert`)
 * - `0x03` + payload (`batch` / `remove`)
 * - `0x04` + little-endian `u32` `reqId` + payload (`page`)
 */
export function encodeArrowFrame(frame) {
  if (!frame || typeof frame !== "object") {
    throw new TypeError("Arrow frame must be an object");
  }
  const payload = toUint8Array(frame.payload);

  if (frame.kind === "schema") {
    const out = new Uint8Array(1 + payload.byteLength);
    out[0] = OP_SCHEMA;
    out.set(payload, 1);
    return out;
  }

  if (frame.kind === "batch") {
    let opcode;
    if (frame.op === "add") opcode = OP_ADD;
    else if (frame.op === "upsert") opcode = OP_UPSERT;
    else if (frame.op === "remove") opcode = OP_REMOVE;
    else throw new RangeError(`Unknown Arrow batch op: ${String(frame.op)}`);

    const out = new Uint8Array(1 + payload.byteLength);
    out[0] = opcode;
    out.set(payload, 1);
    return out;
  }

  if (frame.kind === "page") {
    const reqId = frame.reqId;
    if (!Number.isInteger(reqId) || reqId < 0 || reqId > MAX_UINT32) {
      throw new RangeError(`Arrow page reqId must be a u32 integer, got ${String(reqId)}`);
    }
    const out = new Uint8Array(5 + payload.byteLength);
    out[0] = OP_PAGE;
    new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(1, reqId, true);
    out.set(payload, 5);
    return out;
  }

  throw new RangeError(`Unknown Arrow frame kind: ${String(frame.kind)}`);
}

/**
 * Decodes a binary Arrow WebSocket wire frame into a zero-copy `DecodedArrowFrame`
 * (using `Uint8Array.prototype.subarray` so payload bytes are never copied).
 */
export function decodeArrowFrame(input) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 1) {
    throw new RangeError("Arrow frame is empty: expected at least 1 opcode byte");
  }

  const opcode = bytes[0];
  switch (opcode) {
    case OP_SCHEMA:
      return { kind: "schema", payload: bytes.subarray(1) };
    case OP_ADD:
      return { kind: "batch", op: "add", payload: bytes.subarray(1) };
    case OP_UPSERT:
      return { kind: "batch", op: "upsert", payload: bytes.subarray(1) };
    case OP_REMOVE:
      return { kind: "batch", op: "remove", payload: bytes.subarray(1) };
    case OP_PAGE: {
      if (bytes.byteLength < 5) {
        throw new RangeError(
          `Arrow Page frame truncated: expected at least 5 bytes, got ${bytes.byteLength}`,
        );
      }
      const reqId = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(
        1,
        true,
      );
      return { kind: "page", reqId, payload: bytes.subarray(5) };
    }
    default:
      throw new RangeError(
        `Unknown Arrow frame opcode: 0x${opcode.toString(16).padStart(2, "0")}`,
      );
  }
}

function normalizeSpec(spec) {
  if (!spec || typeof spec !== "object") {
    throw new TypeError("Subscription spec must be an object");
  }
  const endpointRaw = typeof spec.endpoint === "string" ? spec.endpoint.trim() : "";
  const endpoint = endpointRaw || "/ws/flight";
  const ticket = typeof spec.ticket === "string" ? spec.ticket : String(spec.ticket ?? "");
  const modeRaw = typeof spec.mode === "string" ? spec.mode.trim() : "";
  const mode = modeRaw || "stream";
  const groupBy = (spec.groupBy ?? spec.group_by ?? "").trim();
  const valueCol = (spec.valueCol ?? spec.value_col ?? "").trim();
  const priceCol = (spec.priceCol ?? spec.price_col ?? "").trim();
  const live = Boolean(spec.live);
  return { endpoint, ticket, mode, groupBy, valueCol, priceCol, live };
}

/**
 * Computes a deterministic, collision-free canonical key for
 * `(endpoint, ticket, mode, groupBy, valueCol, priceCol, live)`.
 */
export function subscriptionKey(spec) {
  const n = normalizeSpec(spec);
  return JSON.stringify([
    n.endpoint,
    n.ticket,
    n.mode,
    n.groupBy,
    n.valueCol,
    n.priceCol,
    n.live,
  ]);
}

/**
 * Builds the `/ws/flight?...` WebSocket URL matching `roc-axum-arrow`'s `TicketQuery`.
 */
export function buildFlightWsUrl(spec) {
  const n = normalizeSpec(spec);
  let base = n.endpoint;
  if (base.startsWith("http://")) {
    base = `ws://${base.slice("http://".length)}`;
  } else if (base.startsWith("https://")) {
    base = `wss://${base.slice("https://".length)}`;
  } else if (!base.startsWith("ws://") && !base.startsWith("wss://")) {
    const loc = globalThis.location;
    if (loc && typeof loc.host === "string" && loc.host.length > 0) {
      const proto = loc.protocol === "https:" ? "wss:" : "ws:";
      const path = base.startsWith("/") ? base : `/${base}`;
      base = `${proto}//${loc.host}${path}`;
    }
  }

  const params = [
    `ticket=${encodeURIComponent(n.ticket)}`,
    `mode=${encodeURIComponent(n.mode)}`,
  ];
  if (n.groupBy) params.push(`group_by=${encodeURIComponent(n.groupBy)}`);
  if (n.valueCol) params.push(`value_col=${encodeURIComponent(n.valueCol)}`);
  if (n.priceCol) params.push(`price_col=${encodeURIComponent(n.priceCol)}`);
  if (n.live) params.push("live=true");

  const sep = base.includes("?") ? "&" : "?";
  return `${base}${sep}${params.join("&")}`;
}

function extractErrorCode(text) {
  const m = ERR_CODE_RE.exec(text);
  return m ? m[1] : null;
}

const WS_CLOSE_UNAUTHORIZED = 4401;
const WS_CLOSE_FORBIDDEN = 4403;
const WS_CLOSE_DELEGATION_REVOKED = 4410;
const MAX_UINT32 = 0xffffffff;
const ARROW_IPC_CONTINUATION_BYTE = 0xff;

function isForbiddenCode(code, closeCode) {
  return (
    closeCode === WS_CLOSE_FORBIDDEN ||
    code === "ERR_FORBIDDEN" ||
    code === "ERR_MODE_FORBIDDEN" ||
    code === "ERR_COLUMN_FORBIDDEN"
  );
}

function isRevokedCode(code) {
  return code === "ERR_DELEGATION_REVOKED";
}

function resolveCloseErrorCode(closeCode, reason) {
  const extracted = extractErrorCode(reason);
  if (extracted) return extracted;
  if (closeCode === WS_CLOSE_UNAUTHORIZED) return "ERR_UNAUTHORIZED";
  if (closeCode === WS_CLOSE_FORBIDDEN) return "ERR_FORBIDDEN";
  if (closeCode === WS_CLOSE_DELEGATION_REVOKED) return "ERR_DELEGATION_REVOKED";
  return "ERR_WS_CLOSED";
}

function defaultCloseMessage(closeCode) {
  if (closeCode === WS_CLOSE_UNAUTHORIZED) {
    return `WebSocket ticket unauthorized or expired (${WS_CLOSE_UNAUTHORIZED})`;
  }
  if (closeCode === WS_CLOSE_FORBIDDEN) {
    return `WebSocket stream forbidden by policy (${WS_CLOSE_FORBIDDEN})`;
  }
  if (closeCode === WS_CLOSE_DELEGATION_REVOKED) {
    return `Delegation revoked (${WS_CLOSE_DELEGATION_REVOKED})`;
  }
  return `WebSocket closed unexpectedly (${closeCode})`;
}

function defaultWebSocketFactory(url) {
  const WsCtor = globalThis.WebSocket;
  if (typeof WsCtor !== "function") {
    throw new Error("ArrowDataBus: global WebSocket constructor is unavailable");
  }
  return new WsCtor(url);
}

/**
 * Client-side Arrow IPC Data-Plane Bus providing WebSocket deduplication,
 * schema caching/replay for late subscribers, ref-counted teardown,
 * page request routing, and zero-copy binary fan-out.
 */
export class ArrowDataBus {
  #connections = new Map();
  #webSocketFactory;
  #decoder;
  #nextSubscriberId = 0;

  constructor(options = {}) {
    this.#webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.#decoder = options.decoder ?? null;
  }

  /**
   * Subscribes to an Arrow IPC WebSocket stream identified by `subscriptionKey(spec)`.
   * Reuses an existing active WebSocket for the same key and replays the cached
   * latest `schema` frame (and latest `ready`/`meta` control frame) immediately.
   */
  subscribe(spec, callbacks = {}) {
    const normalizedCallbacks =
      typeof callbacks === "function" ? { onFrame: callbacks } : callbacks ?? {};
    const key = subscriptionKey(spec);
    const url = buildFlightWsUrl(spec);

    let entry = this.#connections.get(key);
    if (!entry) {
      entry = this.#openConnection(key, url);
      this.#connections.set(key, entry);
    }

    const subId = ++this.#nextSubscriberId;
    const sub = {
      id: subId,
      key,
      callbacks: normalizedCallbacks,
      active: true,
    };
    entry.subscribers.set(subId, sub);

    const handle = {
      key,
      url,
      unsubscribe: () => {
        this.#removeSubscriber(entry, sub);
      },
      requestPage: (start, end, onPage) => this.#sendPageRequest(entry, sub, start, end, onPage),
      isActive: () => sub.active && this.#connections.get(key) === entry,
    };

    // Replay cached latest schema & metadata to late subscribers immediately (zero-copy).
    if (entry.cachedSchema && sub.active) {
      sub.callbacks.onFrame?.(entry.cachedSchema);
    }
    if (entry.cachedControl && sub.active) {
      sub.callbacks.onControl?.(entry.cachedControl);
    }

    return handle;
  }

  requestPage(handle, start, end, onPage) {
    return handle.requestPage(start, end, onPage);
  }

  unsubscribe(handle) {
    handle?.unsubscribe();
  }

  getCachedSchema(specOrKey) {
    const key = typeof specOrKey === "string" ? specOrKey : subscriptionKey(specOrKey);
    return this.#connections.get(key)?.cachedSchema ?? null;
  }

  stats() {
    let totalSubscribers = 0;
    for (const entry of this.#connections.values()) {
      totalSubscribers += entry.subscribers.size;
    }
    return {
      activeConnections: this.#connections.size,
      totalSubscribers,
    };
  }

  closeAll() {
    const entries = Array.from(this.#connections.values());
    this.#connections.clear();
    for (const entry of entries) {
      entry.closingByClient = true;
      for (const sub of entry.subscribers.values()) {
        sub.active = false;
      }
      entry.subscribers.clear();
      entry.pendingPages.clear();
      entry.pendingSends.length = 0;
      this.#detachAndClose(entry.ws);
    }
  }

  #openConnection(key, url) {
    const ws = this.#webSocketFactory(url);
    ws.binaryType = "arraybuffer";

    const entry = {
      key,
      url,
      ws,
      subscribers: new Map(),
      pendingPages: new Map(),
      pendingSends: [],
      cachedSchema: null,
      cachedControl: null,
      nextReqId: 0,
      closingByClient: false,
    };

    ws.onopen = () => {
      if (entry.closingByClient || this.#connections.get(key) !== entry) return;
      while (entry.pendingSends.length > 0 && ws.readyState < WS_CLOSING) {
        const msg = entry.pendingSends.shift();
        ws.send(msg);
      }
      for (const sub of Array.from(entry.subscribers.values())) {
        if (sub.active) sub.callbacks.onOpen?.();
      }
    };

    ws.onmessage = (ev) => {
      if (entry.closingByClient || this.#connections.get(key) !== entry) return;
      const data = ev?.data;
      if (typeof data === "string") {
        this.#handleTextControl(entry, data);
        return;
      }
      if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
        this.#handleBinaryFrame(entry, data);
        return;
      }
      if (data && typeof data === "object" && typeof data.arrayBuffer === "function") {
        void data.arrayBuffer().then((buf) => {
          if (!entry.closingByClient && this.#connections.get(key) === entry) {
            this.#handleBinaryFrame(entry, buf);
          }
        });
      }
    };

    ws.onerror = (ev) => {
      if (entry.closingByClient || this.#connections.get(key) !== entry) return;
      const err = {
        kind: "socket",
        code: "ERR_WS_ERROR",
        message:
          ev && typeof ev === "object" && "message" in ev && typeof ev.message === "string"
            ? ev.message
            : "WebSocket transport error",
        recoverable: true,
        raw: ev,
      };
      for (const sub of Array.from(entry.subscribers.values())) {
        if (sub.active) sub.callbacks.onError?.(err);
      }
    };

    ws.onclose = (ev) => {
      if (entry.closingByClient) return;
      if (this.#connections.get(key) === entry) {
        this.#connections.delete(key);
      }
      const subs = Array.from(entry.subscribers.values());
      for (const sub of subs) sub.active = false;
      entry.subscribers.clear();
      entry.pendingPages.clear();
      entry.pendingSends.length = 0;

      const closeCode = typeof ev?.code === "number" ? ev.code : 1006;
      const reason = typeof ev?.reason === "string" ? ev.reason : "";
      const wasClean = Boolean(ev?.wasClean);
      const extracted = extractErrorCode(reason);
      const isErrorClose = (closeCode !== 1000 && closeCode !== 1001) || extracted !== null;

      if (isErrorClose) {
        const code = resolveCloseErrorCode(closeCode, reason);
        const err = {
          kind: "close",
          code,
          closeCode,
          reason,
          message: reason || defaultCloseMessage(closeCode),
          revoked: isRevokedCode(code),
          forbidden: isForbiddenCode(code, closeCode),
          recoverable: !isRevokedCode(code) && !isForbiddenCode(code, closeCode),
        };
        for (const sub of subs) {
          sub.callbacks.onError?.(err);
        }
      }

      const closeInfo = { code: closeCode, reason, wasClean };
      for (const sub of subs) {
        sub.callbacks.onClose?.(closeInfo);
      }
    };

    return entry;
  }

  #handleBinaryFrame(entry, raw) {
    let frame;
    try {
      frame = decodeArrowFrame(raw);
    } catch (cause) {
      const err = {
        kind: "protocol",
        code: "ERR_MALFORMED_FRAME",
        message: cause instanceof Error ? cause.message : String(cause),
        recoverable: true,
        raw: cause,
      };
      for (const sub of Array.from(entry.subscribers.values())) {
        if (sub.active) sub.callbacks.onError?.(err);
      }
      return;
    }

    if (this.#decoder) {
      try {
        const schemaPayload =
          frame.kind === "schema" ? frame.payload : entry.cachedSchema?.payload ?? null;
        frame.decoded = this.#decoder(frame, schemaPayload);
      } catch (cause) {
        const err = {
          kind: "protocol",
          code: "ERR_DECODE_FAILED",
          message: cause instanceof Error ? cause.message : String(cause),
          recoverable: true,
          raw: cause,
        };
        for (const sub of Array.from(entry.subscribers.values())) {
          if (sub.active) sub.callbacks.onError?.(err);
        }
        return;
      }
    }

    if (frame.kind === "schema") {
      entry.cachedSchema = frame;
    }

    if (frame.kind === "page") {
      const pending = entry.pendingPages.get(frame.reqId);
      if (pending) {
        entry.pendingPages.delete(frame.reqId);
        const owner = entry.subscribers.get(pending.subscriberId);
        if (owner && owner.active) {
          pending.onPage?.(frame);
          if (owner.active) {
            owner.callbacks.onFrame?.(frame);
          }
        }
        return;
      }
    }

    for (const sub of Array.from(entry.subscribers.values())) {
      if (sub.active) sub.callbacks.onFrame?.(frame);
    }
  }

  #handleTextControl(entry, text) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (cause) {
      const err = {
        kind: "protocol",
        code: "ERR_MALFORMED_CONTROL",
        message: cause instanceof Error ? cause.message : "Malformed JSON control frame",
        recoverable: true,
        raw: text,
      };
      for (const sub of Array.from(entry.subscribers.values())) {
        if (sub.active) sub.callbacks.onError?.(err);
      }
      return;
    }

    if (!parsed || typeof parsed !== "object") return;
    const msg = parsed;

    if (msg.type === "error") {
      const rawMessage =
        typeof msg.message === "string"
          ? msg.message
          : typeof msg.reason === "string"
            ? msg.reason
            : "Arrow stream error";
      const code =
        typeof msg.code === "string" && msg.code.length > 0
          ? msg.code
          : extractErrorCode(rawMessage) ?? "ERR_SERVER";
      const err = {
        kind: "server",
        code,
        message: rawMessage,
        revoked: isRevokedCode(code),
        forbidden: isForbiddenCode(code),
        recoverable: !isRevokedCode(code) && !isForbiddenCode(code),
        raw: msg,
      };
      for (const sub of Array.from(entry.subscribers.values())) {
        if (sub.active) {
          sub.callbacks.onControl?.(msg);
          if (sub.active) sub.callbacks.onError?.(err);
        }
      }
      return;
    }

    if (msg.type === "ready" || msg.type === "meta") {
      entry.cachedControl = msg;
    }

    for (const sub of Array.from(entry.subscribers.values())) {
      if (sub.active) sub.callbacks.onControl?.(msg);
    }
  }

  #sendPageRequest(entry, sub, start, end, onPage) {
    if (!sub.active || this.#connections.get(entry.key) !== entry) {
      throw new Error("ArrowDataBus: cannot request page on an inactive subscription");
    }
    if (entry.ws.readyState === WS_CLOSING || entry.ws.readyState === WS_CLOSED) {
      throw new Error("ArrowDataBus: WebSocket is closing or closed");
    }
    if (!Number.isInteger(start) || start < 0 || !Number.isInteger(end) || end < start) {
      throw new RangeError(`ArrowDataBus: invalid page range [${String(start)}, ${String(end)})`);
    }

    entry.nextReqId = (entry.nextReqId + 1) >>> 0;
    if (entry.nextReqId === 0) entry.nextReqId = 1;
    const reqId = entry.nextReqId;

    entry.pendingPages.set(reqId, { subscriberId: sub.id, onPage });
    const payload = JSON.stringify({ reqId, start, end });

    if (entry.ws.readyState === WS_CONNECTING) {
      entry.pendingSends.push(payload);
    } else {
      entry.ws.send(payload);
    }
    return reqId;
  }

  #removeSubscriber(entry, sub) {
    if (!sub.active) return;
    sub.active = false;
    entry.subscribers.delete(sub.id);

    for (const [reqId, pending] of entry.pendingPages.entries()) {
      if (pending.subscriberId === sub.id) {
        entry.pendingPages.delete(reqId);
      }
    }

    if (entry.subscribers.size === 0 && this.#connections.get(entry.key) === entry) {
      entry.closingByClient = true;
      this.#connections.delete(entry.key);
      entry.pendingPages.clear();
      entry.pendingSends.length = 0;
      this.#detachAndClose(entry.ws);
    }
  }

  #detachAndClose(ws) {
    ws.onopen = null;
    ws.onmessage = null;
    ws.onerror = null;
    ws.onclose = null;
    if (ws.readyState !== WS_CLOSING && ws.readyState !== WS_CLOSED) {
      ws.close(1000, "unsubscribed");
    }
  }
}

// ---------------------------------------------------------------------------
// Default singleton + pure-Roc `[extern.ArrowBus]` convenience functions
// ---------------------------------------------------------------------------

export const arrowBus = new ArrowDataBus();

export function subscribeArrow(spec, onFrameOrCallbacks, onError, onControl, onClose) {
  if (onFrameOrCallbacks && typeof onFrameOrCallbacks === "object") {
    return arrowBus.subscribe(spec, onFrameOrCallbacks);
  }
  return arrowBus.subscribe(spec, {
    onFrame: onFrameOrCallbacks,
    onError,
    onControl,
    onClose,
  });
}

export function requestArrowPage(handle, start, end, onPage) {
  return handle.requestPage(start, end, onPage);
}

export function unsubscribeArrow(handle) {
  handle?.unsubscribe();
}

export function arrowBusStats() {
  return arrowBus.stats();
}

const utf8Decoder = new TextDecoder();

let registeredTableFromIpc = null;
const streamMetaByKey = new Map();

export function setArrowIpcDecoder(fn) {
  registeredTableFromIpc = typeof fn === "function" ? fn : null;
}

export function isArrowIpcPayload(bytes) {
  return (
    bytes.byteLength >= 4 &&
    bytes[0] === ARROW_IPC_CONTINUATION_BYTE &&
    bytes[1] === ARROW_IPC_CONTINUATION_BYTE &&
    bytes[2] === ARROW_IPC_CONTINUATION_BYTE &&
    bytes[3] === ARROW_IPC_CONTINUATION_BYTE
  );
}

function normalizeArrowValue(value) {
  if (typeof value === "bigint") {
    const asNum = Number(value);
    return Number.isSafeInteger(asNum) ? asNum : value.toString();
  }
  return value ?? "";
}

function decodeArrowPayloadToText(key, frame) {
  if (!isArrowIpcPayload(frame.payload) || !registeredTableFromIpc) {
    return utf8Decoder.decode(frame.payload);
  }

  const cachedSchema = arrowBus.getCachedSchema(key)?.payload ?? null;
  const meta = streamMetaByKey.get(key);
  const input =
    frame.kind === "schema" || !cachedSchema
      ? frame.payload
      : [cachedSchema, frame.payload];

  const table = registeredTableFromIpc(input);
  const fields = table.schema?.fields ?? [];
  const columns = fields.map((f) => f.name);
  const fieldTypes = fields.map((f) => String(f.type ?? ""));
  const schemaMeta = table.schema?.metadata;
  const metaDataset = schemaMeta?.get?.("portico.dataset") ?? meta?.dataset ?? "caspian.trades";
  const metaTotal = Number.parseInt(schemaMeta?.get?.("portico.total_rows") ?? "", 10);
  const totalRows = Number.isFinite(metaTotal)
    ? metaTotal
    : (meta?.totalRows ?? table.numRows);

  if (frame.kind === "schema") {
    return JSON.stringify({
      dataset: metaDataset,
      protocol: "apache-arrow-ipc-v1",
      arrowIpc: true,
      columns,
      fieldTypes,
      total_rows: totalRows,
    });
  }

  const colVectors = fields.map((_, idx) => table.getChildAt(idx));
  const rows = [];
  for (let r = 0; r < table.numRows; r += 1) {
    const row = {};
    for (let c = 0; c < columns.length; c += 1) {
      row[columns[c]] = normalizeArrowValue(colVectors[c]?.get(r));
    }
    rows.push(row);
  }

  return JSON.stringify({
    protocol: "apache-arrow-ipc-v1",
    arrowIpc: true,
    reqId: frame.kind === "page" ? frame.reqId : 0,
    columns,
    total: totalRows,
    rows,
  });
}

function serializeFrameForRoc(key, frame) {
  const stats = arrowBus.stats();
  return JSON.stringify({
    kind: frame.kind,
    op: frame.kind === "batch" ? frame.op : "",
    reqId: frame.kind === "page" ? frame.reqId : 0,
    byteLength: frame.payload.byteLength,
    arrowIpc: isArrowIpcPayload(frame.payload),
    payloadText: decodeArrowPayloadToText(key, frame),
    activeConnections: stats.activeConnections,
    totalSubscribers: stats.totalSubscribers,
  });
}

export function subscribeArrowJson(endpoint, mode, ticket, onFrameJson, onErrorJson) {
  const spec = { endpoint, mode, ticket };
  const key = subscriptionKey(spec);
  return arrowBus.subscribe(spec, {
    onControl: (msg) => {
      if (msg && typeof msg === "object") {
        const prev = streamMetaByKey.get(key) ?? {};
        const totalRows =
          typeof msg.totalRows === "number" ? msg.totalRows : prev.totalRows;
        const dataset =
          typeof msg.dataset === "string" ? msg.dataset : prev.dataset;
        streamMetaByKey.set(key, { totalRows, dataset });
      }
    },
    onFrame: (frame) => onFrameJson(serializeFrameForRoc(key, frame)),
    onError: (err) =>
      onErrorJson?.(
        JSON.stringify({
          kind: err.kind,
          code: err.code,
          message: err.message,
          recoverable: err.recoverable,
        }),
      ),
  });
}

export function requestArrowPageJson(handle, start, end, onPageJson) {
  if (!handle) return 0;
  return handle.requestPage(start, end, (frame) => {
    onPageJson?.(serializeFrameForRoc(handle.key, frame));
  });
}

export function arrowBusStatsJson() {
  return JSON.stringify(arrowBus.stats());
}
