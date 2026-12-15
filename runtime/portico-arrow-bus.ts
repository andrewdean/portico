// Zero-dependency browser Arrow IPC Data-Plane Bus (`@portico/arrow-bus`).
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

export const OP_SCHEMA = 0x00 as const;
export const OP_ADD = 0x01 as const;
export const OP_UPSERT = 0x02 as const;
export const OP_REMOVE = 0x03 as const;
export const OP_PAGE = 0x04 as const;

export type ArrowBatchOp = "add" | "upsert" | "remove";
export type ArrowQueryMode = "paged" | "aggregate" | "summary" | "stream";

export type SchemaFrame = {
  readonly kind: "schema";
  readonly payload: Uint8Array;
};

export type BatchFrame = {
  readonly kind: "batch";
  readonly op: ArrowBatchOp;
  readonly payload: Uint8Array;
};

export type PageFrame = {
  readonly kind: "page";
  readonly reqId: number;
  readonly payload: Uint8Array;
};

export type ArrowWireFrame = SchemaFrame | BatchFrame | PageFrame;

export type DecodedSchemaFrame = SchemaFrame & {
  decoded?: unknown;
};

export type DecodedBatchFrame = BatchFrame & {
  decoded?: unknown;
};

export type DecodedPageFrame = PageFrame & {
  decoded?: unknown;
};

export type DecodedArrowFrame =
  | DecodedSchemaFrame
  | DecodedBatchFrame
  | DecodedPageFrame;

export type ArrowControlMessage = {
  readonly type: string;
  readonly [key: string]: unknown;
};

export type ArrowBusErrorKind = "server" | "close" | "socket" | "protocol";

export type ArrowBusError = {
  readonly kind: ArrowBusErrorKind;
  readonly code: string;
  readonly message: string;
  readonly closeCode?: number;
  readonly reason?: string;
  readonly revoked?: boolean;
  readonly forbidden?: boolean;
  readonly recoverable?: boolean;
  readonly raw?: unknown;
};

export type ArrowCloseInfo = {
  readonly code: number;
  readonly reason: string;
  readonly wasClean: boolean;
};

export type SubscriptionSpec = {
  readonly endpoint?: string;
  readonly ticket: string;
  readonly mode?: ArrowQueryMode | string;
  readonly groupBy?: string;
  readonly valueCol?: string;
  readonly priceCol?: string;
  readonly live?: boolean;
  // Snake-case aliases for direct pure-Roc `[extern.ArrowBus]` record binding.
  readonly group_by?: string;
  readonly value_col?: string;
  readonly price_col?: string;
};

export type ArrowSubscriptionCallbacks = {
  readonly onFrame?: (frame: DecodedArrowFrame) => void;
  readonly onControl?: (msg: ArrowControlMessage) => void;
  readonly onError?: (err: ArrowBusError) => void;
  readonly onClose?: (info: ArrowCloseInfo) => void;
  readonly onOpen?: () => void;
};

export type ArrowSubscriptionHandle = {
  readonly key: string;
  readonly url: string;
  readonly unsubscribe: () => void;
  readonly requestPage: (
    start: number,
    end: number,
    onPage?: (frame: DecodedPageFrame) => void,
  ) => number;
  readonly isActive: () => boolean;
};

export type ArrowBusStats = {
  readonly activeConnections: number;
  readonly totalSubscribers: number;
};

export type ArrowFrameDecoder = (
  frame: DecodedArrowFrame,
  schemaPayload: Uint8Array | null,
) => unknown;

export type WebSocketLike = {
  binaryType: string;
  readonly readyState: number;
  send(data: string | ArrayBufferLike | ArrayBufferView): void;
  close(code?: number, reason?: string): void;
  onopen: ((ev?: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev?: unknown) => void) | null;
  onclose: ((ev?: { code?: number; reason?: string; wasClean?: boolean }) => void) | null;
};

export type ArrowDataBusOptions = {
  readonly webSocketFactory?: (url: string) => WebSocketLike;
  readonly decoder?: ArrowFrameDecoder;
};

const WS_CONNECTING = 0;
const WS_CLOSING = 2;
const WS_CLOSED = 3;

const ERR_CODE_RE = /\b(ERR_[A-Z0-9_]+)\b/;

function toUint8Array(input: Uint8Array | ArrayBuffer | ArrayBufferView): Uint8Array {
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
export function encodeArrowFrame(frame: ArrowWireFrame): Uint8Array {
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
    let opcode: number;
    if (frame.op === "add") opcode = OP_ADD;
    else if (frame.op === "upsert") opcode = OP_UPSERT;
    else if (frame.op === "remove") opcode = OP_REMOVE;
    else throw new RangeError(`Unknown Arrow batch op: ${String((frame as { op?: unknown }).op)}`);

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

  throw new RangeError(`Unknown Arrow frame kind: ${String((frame as { kind?: unknown }).kind)}`);
}

/**
 * Decodes a binary Arrow WebSocket wire frame into a zero-copy `DecodedArrowFrame`
 * (using `Uint8Array.prototype.subarray` so payload bytes are never copied).
 */
export function decodeArrowFrame(
  input: Uint8Array | ArrayBuffer | ArrayBufferView,
): DecodedArrowFrame {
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
        `Unknown Arrow frame opcode: 0x${opcode!.toString(16).padStart(2, "0")}`,
      );
  }
}

type NormalizedSpec = {
  readonly endpoint: string;
  readonly ticket: string;
  readonly mode: string;
  readonly groupBy: string;
  readonly valueCol: string;
  readonly priceCol: string;
  readonly live: boolean;
};

function normalizeSpec(spec: SubscriptionSpec): NormalizedSpec {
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
export function subscriptionKey(spec: SubscriptionSpec): string {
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
export function buildFlightWsUrl(spec: SubscriptionSpec): string {
  const n = normalizeSpec(spec);
  let base = n.endpoint;
  if (base.startsWith("http://")) {
    base = `ws://${base.slice("http://".length)}`;
  } else if (base.startsWith("https://")) {
    base = `wss://${base.slice("https://".length)}`;
  } else if (!base.startsWith("ws://") && !base.startsWith("wss://")) {
    const loc = (globalThis as { location?: { protocol?: string; host?: string } }).location;
    if (loc && typeof loc.host === "string" && loc.host.length > 0) {
      const proto = loc.protocol === "https:" ? "wss:" : "ws:";
      const path = base.startsWith("/") ? base : `/${base}`;
      base = `${proto}//${loc.host}${path}`;
    }
  }

  const params: string[] = [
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

function extractErrorCode(text: string): string | null {
  const m = ERR_CODE_RE.exec(text);
  return m ? m[1]! : null;
}

const WS_CLOSE_UNAUTHORIZED = 4401;
const WS_CLOSE_FORBIDDEN = 4403;
const WS_CLOSE_DELEGATION_REVOKED = 4410;
const MAX_UINT32 = 0xffffffff;
const ARROW_IPC_CONTINUATION_BYTE = 0xff;

function isForbiddenCode(code: string, closeCode?: number): boolean {
  return (
    closeCode === WS_CLOSE_FORBIDDEN ||
    code === "ERR_FORBIDDEN" ||
    code === "ERR_MODE_FORBIDDEN" ||
    code === "ERR_COLUMN_FORBIDDEN"
  );
}

function isRevokedCode(code: string): boolean {
  return code === "ERR_DELEGATION_REVOKED";
}

function resolveCloseErrorCode(closeCode: number, reason: string): string {
  const extracted = extractErrorCode(reason);
  if (extracted) return extracted;
  if (closeCode === WS_CLOSE_UNAUTHORIZED) return "ERR_UNAUTHORIZED";
  if (closeCode === WS_CLOSE_FORBIDDEN) return "ERR_FORBIDDEN";
  if (closeCode === WS_CLOSE_DELEGATION_REVOKED) return "ERR_DELEGATION_REVOKED";
  return "ERR_WS_CLOSED";
}

function defaultCloseMessage(closeCode: number): string {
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

type SubscriberRecord = {
  readonly id: number;
  readonly key: string;
  readonly callbacks: ArrowSubscriptionCallbacks;
  active: boolean;
};

type PendingPageRecord = {
  readonly subscriberId: number;
  readonly onPage?: (frame: DecodedPageFrame) => void;
};

type ConnectionEntry = {
  readonly key: string;
  readonly url: string;
  readonly ws: WebSocketLike;
  readonly subscribers: Map<number, SubscriberRecord>;
  readonly pendingPages: Map<number, PendingPageRecord>;
  readonly pendingSends: string[];
  cachedSchema: DecodedSchemaFrame | null;
  cachedControl: ArrowControlMessage | null;
  nextReqId: number;
  closingByClient: boolean;
};

function defaultWebSocketFactory(url: string): WebSocketLike {
  const WsCtor = (globalThis as { WebSocket?: new (url: string) => WebSocketLike }).WebSocket;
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
  readonly #connections = new Map<string, ConnectionEntry>();
  readonly #webSocketFactory: (url: string) => WebSocketLike;
  readonly #decoder: ArrowFrameDecoder | null;
  #nextSubscriberId = 0;

  constructor(options: ArrowDataBusOptions = {}) {
    this.#webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.#decoder = options.decoder ?? null;
  }

  /**
   * Subscribes to an Arrow IPC WebSocket stream identified by `subscriptionKey(spec)`.
   * Reuses an existing active WebSocket for the same key and replays the cached
   * latest `schema` frame (and latest `ready`/`meta` control frame) immediately.
   */
  subscribe(
    spec: SubscriptionSpec,
    callbacks: ArrowSubscriptionCallbacks | ((frame: DecodedArrowFrame) => void) = {},
  ): ArrowSubscriptionHandle {
    const normalizedCallbacks: ArrowSubscriptionCallbacks =
      typeof callbacks === "function" ? { onFrame: callbacks } : callbacks ?? {};
    const key = subscriptionKey(spec);
    const url = buildFlightWsUrl(spec);

    let entry = this.#connections.get(key);
    if (!entry) {
      entry = this.#openConnection(key, url);
      this.#connections.set(key, entry);
    }

    const subId = ++this.#nextSubscriberId;
    const sub: SubscriberRecord = {
      id: subId,
      key,
      callbacks: normalizedCallbacks,
      active: true,
    };
    entry.subscribers.set(subId, sub);

    const handle: ArrowSubscriptionHandle = {
      key,
      url,
      unsubscribe: () => {
        this.#removeSubscriber(entry!, sub);
      },
      requestPage: (start, end, onPage) => this.#sendPageRequest(entry!, sub, start, end, onPage),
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

  requestPage(
    handle: ArrowSubscriptionHandle,
    start: number,
    end: number,
    onPage?: (frame: DecodedPageFrame) => void,
  ): number {
    return handle.requestPage(start, end, onPage);
  }

  unsubscribe(handle: ArrowSubscriptionHandle | null | undefined): void {
    handle?.unsubscribe();
  }

  getCachedSchema(specOrKey: SubscriptionSpec | string): DecodedSchemaFrame | null {
    const key = typeof specOrKey === "string" ? specOrKey : subscriptionKey(specOrKey);
    return this.#connections.get(key)?.cachedSchema ?? null;
  }

  stats(): ArrowBusStats {
    let totalSubscribers = 0;
    for (const entry of this.#connections.values()) {
      totalSubscribers += entry.subscribers.size;
    }
    return {
      activeConnections: this.#connections.size,
      totalSubscribers,
    };
  }

  closeAll(): void {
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

  #openConnection(key: string, url: string): ConnectionEntry {
    const ws = this.#webSocketFactory(url);
    ws.binaryType = "arraybuffer";

    const entry: ConnectionEntry = {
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
        const msg = entry.pendingSends.shift()!;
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
      if (
        data &&
        typeof data === "object" &&
        typeof (data as { arrayBuffer?: unknown }).arrayBuffer === "function"
      ) {
        void (data as { arrayBuffer: () => Promise<ArrayBuffer> })
          .arrayBuffer()
          .then((buf) => {
            if (!entry.closingByClient && this.#connections.get(key) === entry) {
              this.#handleBinaryFrame(entry, buf);
            }
          });
      }
    };

    ws.onerror = (ev) => {
      if (entry.closingByClient || this.#connections.get(key) !== entry) return;
      const err: ArrowBusError = {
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
        const err: ArrowBusError = {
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

      const closeInfo: ArrowCloseInfo = { code: closeCode, reason, wasClean };
      for (const sub of subs) {
        sub.callbacks.onClose?.(closeInfo);
      }
    };

    return entry;
  }

  #handleBinaryFrame(
    entry: ConnectionEntry,
    raw: ArrayBuffer | ArrayBufferView,
  ): void {
    let frame: DecodedArrowFrame;
    try {
      frame = decodeArrowFrame(raw);
    } catch (cause) {
      const err: ArrowBusError = {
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
        const err: ArrowBusError = {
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

  #handleTextControl(entry: ConnectionEntry, text: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (cause) {
      const err: ArrowBusError = {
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
    const msg = parsed as ArrowControlMessage;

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
      const err: ArrowBusError = {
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

  #sendPageRequest(
    entry: ConnectionEntry,
    sub: SubscriberRecord,
    start: number,
    end: number,
    onPage?: (frame: DecodedPageFrame) => void,
  ): number {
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

  #removeSubscriber(entry: ConnectionEntry, sub: SubscriberRecord): void {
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

  #detachAndClose(ws: WebSocketLike): void {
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

export function subscribeArrow(
  spec: SubscriptionSpec,
  onFrameOrCallbacks?: ArrowSubscriptionCallbacks | ((frame: DecodedArrowFrame) => void),
  onError?: (err: ArrowBusError) => void,
  onControl?: (msg: ArrowControlMessage) => void,
  onClose?: (info: ArrowCloseInfo) => void,
): ArrowSubscriptionHandle {
  if (
    onFrameOrCallbacks &&
    typeof onFrameOrCallbacks === "object"
  ) {
    return arrowBus.subscribe(spec, onFrameOrCallbacks);
  }
  return arrowBus.subscribe(spec, {
    onFrame: onFrameOrCallbacks,
    onError,
    onControl,
    onClose,
  });
}

export function requestArrowPage(
  handle: ArrowSubscriptionHandle,
  start: number,
  end: number,
  onPage?: (frame: DecodedPageFrame) => void,
): number {
  return handle.requestPage(start, end, onPage);
}

export function unsubscribeArrow(
  handle: ArrowSubscriptionHandle | null | undefined,
): void {
  handle?.unsubscribe();
}

export function arrowBusStats(): ArrowBusStats {
  return arrowBus.stats();
}

const utf8Decoder = new TextDecoder();

export interface ArrowTableFieldLike {
  readonly name: string;
  readonly type?: unknown;
}

export interface ArrowColumnLike {
  get(index: number): unknown;
}

export interface ArrowTableLike {
  readonly numRows: number;
  readonly schema: {
    readonly fields: readonly ArrowTableFieldLike[];
    readonly metadata?: ReadonlyMap<string, string>;
  };
  getChildAt(index: number): ArrowColumnLike | null | undefined;
}

export type TableFromIpcFn = (input: Uint8Array | readonly Uint8Array[]) => ArrowTableLike;

let registeredTableFromIpc: TableFromIpcFn | null = null;
const streamMetaByKey = new Map<string, { totalRows?: number; dataset?: string }>();

/**
 * Registers an Apache Arrow `tableFromIPC` function (e.g. from `@portico/apache-arrow`)
 * so binary Arrow IPC streaming frames (`0xFF 0xFF 0xFF 0xFF` continuation marker)
 * are automatically decoded into typed columnar rows for pure-Roc widgets.
 */
export function setArrowIpcDecoder(fn: TableFromIpcFn | null): void {
  registeredTableFromIpc = fn;
}

/**
 * Returns `true` when `bytes` begins with the Apache Arrow IPC streaming
 * continuation marker (`0xFF 0xFF 0xFF 0xFF`).
 */
export function isArrowIpcPayload(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 4 &&
    bytes[0] === ARROW_IPC_CONTINUATION_BYTE &&
    bytes[1] === ARROW_IPC_CONTINUATION_BYTE &&
    bytes[2] === ARROW_IPC_CONTINUATION_BYTE &&
    bytes[3] === ARROW_IPC_CONTINUATION_BYTE
  );
}

function normalizeArrowValue(value: unknown): unknown {
  if (typeof value === "bigint") {
    const asNum = Number(value);
    return Number.isSafeInteger(asNum) ? asNum : value.toString();
  }
  return value ?? "";
}

function decodeArrowPayloadToText(
  key: string,
  frame: DecodedArrowFrame,
): string {
  if (!isArrowIpcPayload(frame.payload) || !registeredTableFromIpc) {
    return utf8Decoder.decode(frame.payload);
  }

  const cachedSchema = arrowBus.getCachedSchema(key)?.payload ?? null;
  const meta = streamMetaByKey.get(key);
  const input: Uint8Array | Uint8Array[] =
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
  const rows: Record<string, unknown>[] = [];
  for (let r = 0; r < table.numRows; r += 1) {
    const row: Record<string, unknown> = {};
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

function serializeFrameForRoc(key: string, frame: DecodedArrowFrame): string {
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

/**
 * Pure-Roc friendly wrapper: subscribes using flat string arguments and delivers
 * each decoded binary frame / error as a JSON string for `JsJson` parsing.
 */
export function subscribeArrowJson(
  endpoint: string,
  mode: ArrowQueryMode,
  ticket: string,
  onFrameJson: (frameJson: string) => void,
  onErrorJson?: (errJson: string) => void,
): ArrowSubscriptionHandle {
  const spec: SubscriptionSpec = { endpoint, mode, ticket };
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

/**
 * Pure-Roc friendly wrapper for `requestArrowPage`: delivers the matching `0x04 Page`
 * response as a JSON string with decoded little-endian `u32` `reqId` and payload text.
 */
export function requestArrowPageJson(
  handle: ArrowSubscriptionHandle | null | undefined,
  start: number,
  end: number,
  onPageJson?: (frameJson: string) => void,
): number {
  if (!handle) return 0;
  return handle.requestPage(start, end, (frame) => {
    onPageJson?.(serializeFrameForRoc(handle.key, frame));
  });
}

/**
 * Pure-Roc friendly wrapper returning `arrowBus.stats()` as a JSON string.
 */
export function arrowBusStatsJson(): string {
  return JSON.stringify(arrowBus.stats());
}
