// Zero-dependency Offline Mutation Queue & Sync Controller (`@portico/offline-queue`).
// Queues HTTP mutations while offline (or on network failure), persists them safely to
// `localStorage` (or injected storage), and replays them sequentially in FIFO order on reconnect.

export const DEFAULT_STORAGE_KEY = "portico.offline_queue.v1";
export const DEFAULT_MAX_ITEMS = 50;
export const DEFAULT_MAX_RETRIES = 3;

let idSeq = 0;

function generateItemId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    try {
      return crypto.randomUUID();
    } catch {
      // Fallback below when randomUUID is unavailable in restricted contexts.
    }
  }
  idSeq += 1;
  return `portico-oq-${Date.now().toString(36)}-${idSeq.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

function getDefaultStorage() {
  try {
    if (typeof globalThis !== "undefined" && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    // Accessing localStorage can throw SecurityError in sandboxed frames.
  }
  return null;
}

function resolveOnlineChecker(isOnlineOpt) {
  if (typeof isOnlineOpt === "function") {
    return () => {
      try {
        return Boolean(isOnlineOpt());
      } catch {
        return false;
      }
    };
  }
  if (typeof isOnlineOpt === "boolean") {
    return () => isOnlineOpt;
  }
  return () => {
    if (typeof navigator !== "undefined" && typeof navigator.onLine === "boolean") {
      return navigator.onLine;
    }
    return true;
  };
}

function normalizePositiveInt(value, fallback) {
  const n = Math.floor(Number(value));
  return Number.isFinite(n) && n >= 1 ? n : fallback;
}

function cloneHeaders(headers) {
  if (!headers || typeof headers !== "object") return {};
  const out = {};
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((v, k) => {
      out[k] = String(v);
    });
    return out;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined && v !== null) {
      out[k] = String(v);
    }
  }
  return out;
}

function cloneItem(item) {
  return {
    id: item.id,
    url: item.url,
    method: item.method,
    headers: { ...item.headers },
    body: item.body,
    label: item.label,
    enqueuedAt: item.enqueuedAt,
    attempts: item.attempts,
  };
}

function normalizePersistedItem(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (typeof raw.url !== "string" || raw.url.trim().length === 0) return null;
  const method =
    typeof raw.method === "string" && raw.method.trim().length > 0
      ? raw.method.trim().toUpperCase()
      : "POST";
  const attempts = Number.isFinite(Number(raw.attempts)) && Number(raw.attempts) >= 0
    ? Math.floor(Number(raw.attempts))
    : 0;
  const enqueuedAt = Number.isFinite(Number(raw.enqueuedAt))
    ? Number(raw.enqueuedAt)
    : Date.now();
  return {
    id: typeof raw.id === "string" && raw.id.length > 0 ? raw.id : generateItemId(),
    url: raw.url.trim(),
    method,
    headers: cloneHeaders(raw.headers),
    body: raw.body === undefined ? null : raw.body,
    label: raw.label == null ? "" : String(raw.label),
    enqueuedAt,
    attempts,
  };
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function buildFetchInit(item) {
  const headers = { ...item.headers };
  const init = {
    method: item.method,
    headers,
  };
  if (item.body !== null && item.body !== undefined && item.method !== "GET" && item.method !== "HEAD") {
    if (isPlainObject(item.body) || Array.isArray(item.body)) {
      init.body = JSON.stringify(item.body);
      const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === "content-type");
      if (!hasContentType) {
        headers["Content-Type"] = "application/json";
      }
    } else {
      init.body = item.body;
    }
  }
  return init;
}

/**
 * Creates a zero-dependency offline mutation queue with persistent storage,
 * FIFO reconnect replay, retry eviction, and browser online/offline listeners.
 *
 * @param {object} [options]
 * @param {string} [options.storageKey="portico.offline_queue.v1"]
 * @param {number} [options.maxItems=50]
 * @param {number} [options.maxRetries=3]
 * @param {Storage|null} [options.storage]
 * @param {typeof fetch} [options.fetchImpl]
 * @param {(() => boolean)|boolean} [options.isOnline]
 * @param {(status: object) => void} [options.onChange]
 */
export function createOfflineQueue(options = {}) {
  const storageKey =
    typeof options.storageKey === "string" && options.storageKey.trim().length > 0
      ? options.storageKey.trim()
      : DEFAULT_STORAGE_KEY;
  const maxItems = normalizePositiveInt(options.maxItems ?? DEFAULT_MAX_ITEMS, DEFAULT_MAX_ITEMS);
  const maxRetries = normalizePositiveInt(
    options.maxRetries ?? DEFAULT_MAX_RETRIES,
    DEFAULT_MAX_RETRIES,
  );
  const storage = options.storage === undefined ? getDefaultStorage() : options.storage;
  const fetchImpl = typeof options.fetchImpl === "function" ? options.fetchImpl : null;
  const checkOnline = resolveOnlineChecker(options.isOnline);
  const onChange = typeof options.onChange === "function" ? options.onChange : null;

  /** @type {Array<{id: string, url: string, method: string, headers: Record<string, string>, body: any, label: string, enqueuedAt: number, attempts: number}>} */
  let queue = [];
  let syncing = false;
  let lastError = null;
  let started = false;
  let onWindowOnline = null;
  let onWindowOffline = null;

  function loadFromStorage() {
    if (!storage || typeof storage.getItem !== "function") return [];
    try {
      const raw = storage.getItem(storageKey);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      const normalized = [];
      for (const entry of parsed) {
        const item = normalizePersistedItem(entry);
        if (item) normalized.push(item);
      }
      if (normalized.length > maxItems) {
        return normalized.slice(normalized.length - maxItems);
      }
      return normalized;
    } catch {
      return [];
    }
  }

  function persist() {
    if (!storage || typeof storage.setItem !== "function") return;
    try {
      storage.setItem(storageKey, JSON.stringify(queue));
    } catch {
      // Ignore QuotaExceededError / SecurityError so in-memory queue continues safely.
    }
  }

  function list() {
    return queue.map(cloneItem);
  }

  function size() {
    return queue.length;
  }

  function peek() {
    return queue.length > 0 ? cloneItem(queue[0]) : null;
  }

  function status() {
    return {
      online: checkOnline(),
      pending: queue.length,
      syncing,
      lastError,
      items: list(),
    };
  }

  function notifyChange() {
    if (!onChange) return;
    try {
      onChange(status());
    } catch {
      // Never allow consumer callback errors to disrupt queue state transitions.
    }
  }

  function invokeFetch(url, init) {
    if (fetchImpl) {
      return fetchImpl(url, init);
    }
    if (typeof globalThis !== "undefined" && typeof globalThis.fetch === "function") {
      return globalThis.fetch(url, init);
    }
    return Promise.reject(new TypeError("portico-offline-queue: fetch is not available"));
  }

  function normalizeRequest(request) {
    if (!request || typeof request !== "object") {
      throw new TypeError("portico-offline-queue: request must be an object");
    }
    const { url, method = "POST", headers = {}, body = null, label = "" } = request;
    if (typeof url !== "string" || url.trim().length === 0) {
      throw new TypeError("portico-offline-queue: url must be a non-empty string");
    }
    const cleanMethod =
      typeof method === "string" && method.trim().length > 0
        ? method.trim().toUpperCase()
        : "POST";
    return {
      url: url.trim(),
      method: cleanMethod,
      headers: cloneHeaders(headers),
      body: body === undefined ? null : body,
      label: label == null ? "" : String(label),
    };
  }

  /**
   * Enqueues a request in memory, caps queue length to `maxItems` (dropping oldest),
   * persists to storage, and emits `onChange(status())`.
   */
  function enqueue(request) {
    const normalized = normalizeRequest(request);
    const entry = {
      id: generateItemId(),
      url: normalized.url,
      method: normalized.method,
      headers: normalized.headers,
      body: normalized.body,
      label: normalized.label,
      enqueuedAt: Date.now(),
      attempts: 0,
    };

    queue.push(entry);
    while (queue.length > maxItems) {
      queue.shift();
    }

    persist();
    notifyChange();
    return cloneItem(entry);
  }

  /**
   * Replays queued mutations sequentially in FIFO order when online.
   * Stops immediately on network failure (preserving remaining items), and
   * increments `attempts` on HTTP 4xx/5xx (evicting once `attempts >= maxRetries`).
   */
  async function flush() {
    if (!checkOnline() || syncing || queue.length === 0) {
      return { replayed: 0, failed: 0, remaining: queue.length };
    }

    syncing = true;
    notifyChange();

    let replayed = 0;
    let failed = 0;
    let networkInterrupted = false;

    try {
      const batch = queue.slice();
      for (const item of batch) {
        const idx = queue.indexOf(item);
        if (idx === -1) continue;

        if (!checkOnline()) {
          networkInterrupted = true;
          break;
        }

        let res;
        try {
          res = await invokeFetch(item.url, buildFetchInit(item));
        } catch (err) {
          networkInterrupted = true;
          lastError =
            err && typeof err === "object" && "message" in err && err.message
              ? String(err.message)
              : String(err || "Network error");
          break;
        }

        const currentIdx = queue.indexOf(item);
        if (res && res.ok) {
          if (currentIdx !== -1) {
            queue.splice(currentIdx, 1);
          }
          replayed += 1;
          persist();
        } else {
          item.attempts += 1;
          failed += 1;
          const statusNum = res && typeof res.status === "number" ? res.status : 0;
          const statusText = res && typeof res.statusText === "string" ? res.statusText.trim() : "";
          const labelPart = item.label ? ` [${item.label}]` : "";
          lastError = statusText
            ? `HTTP ${statusNum} ${statusText}${labelPart}`
            : `HTTP ${statusNum || "ERROR"}${labelPart}`;

          if (item.attempts >= maxRetries && currentIdx !== -1) {
            queue.splice(currentIdx, 1);
          }
          persist();
        }
      }

      if (!networkInterrupted && failed === 0 && replayed > 0) {
        lastError = null;
      }
    } finally {
      syncing = false;
      persist();
      notifyChange();
    }

    return {
      replayed,
      failed,
      remaining: queue.length,
    };
  }

  /**
   * Executes a request immediately when online, or queues it immediately when offline.
   * Automatically queues the request if an online `fetch` rejects with a network error.
   */
  async function executeOrQueue(request) {
    const normalized = normalizeRequest(request);

    if (!checkOnline()) {
      const queued = enqueue(normalized);
      return { queued: true, ok: false, id: queued.id };
    }

    try {
      const res = await invokeFetch(normalized.url, buildFetchInit(normalized));
      return {
        queued: false,
        ok: Boolean(res && res.ok),
        status: res && typeof res.status === "number" ? res.status : 0,
        response: res,
      };
    } catch (err) {
      lastError =
        err && typeof err === "object" && "message" in err && err.message
          ? String(err.message)
          : String(err || "Network error");
      const queued = enqueue(normalized);
      return { queued: true, ok: false, id: queued.id };
    }
  }

  /**
   * Empties the queue, clears `lastError`, persists, and notifies listeners.
   */
  function clear() {
    queue = [];
    lastError = null;
    persist();
    notifyChange();
  }

  /**
   * Attaches browser `window` `"online"` and `"offline"` listeners safely (no-op in Node).
   */
  function start() {
    if (started) return;
    started = true;

    if (
      typeof globalThis !== "undefined" &&
      globalThis.window &&
      typeof globalThis.window.addEventListener === "function"
    ) {
      onWindowOnline = () => {
        notifyChange();
        void flush().catch(() => {
          // Swallow unexpected background flush errors.
        });
      };
      onWindowOffline = () => {
        notifyChange();
      };
      globalThis.window.addEventListener("online", onWindowOnline);
      globalThis.window.addEventListener("offline", onWindowOffline);
    }
  }

  /**
   * Detaches browser `window` `"online"` and `"offline"` listeners safely.
   */
  function stop() {
    if (!started) return;
    started = false;

    if (
      typeof globalThis !== "undefined" &&
      globalThis.window &&
      typeof globalThis.window.removeEventListener === "function"
    ) {
      if (onWindowOnline) {
        globalThis.window.removeEventListener("online", onWindowOnline);
      }
      if (onWindowOffline) {
        globalThis.window.removeEventListener("offline", onWindowOffline);
      }
    }
    onWindowOnline = null;
    onWindowOffline = null;
  }

  // Rehydrate any persisted items on creation.
  queue = loadFromStorage();

  return {
    enqueue,
    peek,
    list,
    size,
    status,
    flush,
    executeOrQueue,
    clear,
    start,
    stop,
  };
}

/**
 * Convenience initializer that creates an offline queue, attaches it to
 * `globalThis.__porticoOfflineQueue`, and wires `online`/`offline` listeners.
 */
export function initOfflineQueue(options = {}) {
  const queue = createOfflineQueue(options);
  if (options?.global !== false && typeof globalThis !== "undefined") {
    globalThis.__porticoOfflineQueue = queue;
  }
  if (options?.autoStart !== false) {
    queue.start();
  }
  return queue;
}

export default createOfflineQueue;
