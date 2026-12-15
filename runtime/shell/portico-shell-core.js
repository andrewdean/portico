/**
 * Portico Portal Framework — Shell Core Utilities & Config Normalization
 * Zero domain literals and zero external bare-specifier dependencies so this module
 * can be imported directly in both browsers and Node.js unit tests.
 */

export const DEFAULT_SHELL_CONFIG = Object.freeze({
  defaultPrincipal: "",
  defaultSymbol: "",
  defaultTenant: "production",
  defaultRoute: "/",
  defaultExportDataset: "dataset",
  defaultDelegationId: "",
  defaultAgentPrincipal: "",
  quickPeekWidgetMap: Object.freeze({}),
  quickPeekDefaultWidget: "",
  quickPeekFallbackTiles: Object.freeze([]),
  policyPresets: Object.freeze({}),
  draftSliceId: "",
  draftRemoveRuleRegex: "",
  draftExposePreset: null,
  draftViolationNamespace: "other_slice",
  policyApproverPair: Object.freeze([]),
  mcpPresets: Object.freeze({}),
  devHarnessDefaults: Object.freeze({
    symbol: "",
    slice: "",
    mcpTool: "",
    mcpArgs: "{}",
    mcpExportTool: "",
    mcpExportArgs: "{}",
    defaultIframeSrc: "",
    arrowTicketEndpoint: "",
    arrowWsEndpoint: "",
  }),
  tenants: Object.freeze({}),
  workspaceLabels: Object.freeze({
    default: "Default Workspace",
  }),
  defaultWorkspaceTiles: Object.freeze([]),
  lockedTileIds: Object.freeze(["t-org-compliance-lock"]),
  defaultWidgetEntries: Object.freeze([]),
  sharedStylesheetUrl: "/static/styles/portal.css",
  telemetryEndpoint: "/api/telemetry/rum",
  opsServiceMetricsKey: "",
  symbolPattern: "",
  featureFlags: Object.freeze({}),
});

const POLICY_META_KEYS = new Set(["draftRemoveRuleRegex", "draftSliceId", "draftExposePreset"]);

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function asString(v, fallback = "") {
  return typeof v === "string" ? v : fallback;
}

function normalizeStringMap(raw) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === "string" && k.length > 0) {
      out[k] = v;
    }
  }
  return out;
}

function normalizePolicyPresets(raw) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const [id, preset] of Object.entries(raw)) {
    if (POLICY_META_KEYS.has(id) || !isPlainObject(preset)) continue;
    out[id] = {
      principal: asString(preset.principal),
      action: asString(preset.action),
      resource: asString(preset.resource),
      slice_id: asString(preset.slice_id),
      columns: Array.isArray(preset.columns)
        ? preset.columns.map(String).join(",")
        : asString(preset.columns),
      revoked: Boolean(preset.revoked),
    };
  }
  return out;
}

function normalizeMcpPresets(raw) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const [id, preset] of Object.entries(raw)) {
    if (!isPlainObject(preset)) continue;
    const rawArgs = preset.args;
    const argsStr =
      typeof rawArgs === "string"
        ? rawArgs
        : isPlainObject(rawArgs) || Array.isArray(rawArgs)
          ? JSON.stringify(rawArgs)
          : "{}";
    out[id] = {
      principal: asString(preset.principal),
      tool: asString(preset.tool),
      args: argsStr,
      hitl: Boolean(preset.hitl),
    };
  }
  return out;
}

function normalizeTenants(raw) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const [id, info] of Object.entries(raw)) {
    if (!id) continue;
    if (typeof info === "string") {
      out[id] = { label: info, badgeClass: "pill pill-info mono" };
    } else if (isPlainObject(info)) {
      out[id] = {
        label: asString(info.label, id.toUpperCase()),
        badgeClass: asString(info.badgeClass, "pill pill-info mono"),
      };
    }
  }
  return out;
}

function normalizeDevHarnessDefaults(raw) {
  const src = isPlainObject(raw) ? raw : {};
  const formatArgs = (val, fallback) => {
    if (typeof val === "string") return val;
    if (isPlainObject(val) || Array.isArray(val)) return JSON.stringify(val);
    return fallback;
  };
  return {
    symbol: asString(src.symbol),
    slice: asString(src.slice),
    mcpTool: asString(src.mcpTool),
    mcpArgs: formatArgs(src.mcpArgs, "{}"),
    mcpExportTool: asString(src.mcpExportTool),
    mcpExportArgs: formatArgs(src.mcpExportArgs, "{}"),
    defaultIframeSrc: asString(src.defaultIframeSrc),
    arrowTicketEndpoint: asString(src.arrowTicketEndpoint),
    arrowWsEndpoint: asString(src.arrowWsEndpoint),
  };
}

function normalizeFeatureFlags(raw) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === "boolean" && k.length > 0) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Normalize a raw shell config object into a complete, domain-neutral configuration.
 */
export function normalizeShellConfig(raw) {
  const src = isPlainObject(raw) ? raw : {};
  const rawPolicyObj = isPlainObject(src.policyPresets) ? src.policyPresets : {};
  const workspaceLabels = {
    default: "Default Workspace",
    ...normalizeStringMap(src.workspaceLabels),
  };

  const defaultWidgetEntries = Array.isArray(src.defaultWidgetEntries)
    ? src.defaultWidgetEntries.filter((e) => typeof e === "string" && e.startsWith("/"))
    : [];

  const defaultWorkspaceTiles = Array.isArray(src.defaultWorkspaceTiles)
    ? src.defaultWorkspaceTiles.filter((t) => isPlainObject(t) && typeof t.widgetId === "string")
    : [];

  const quickPeekFallbackTiles = Array.isArray(src.quickPeekFallbackTiles)
    ? src.quickPeekFallbackTiles.filter((t) => isPlainObject(t) && typeof t.widgetId === "string")
    : [];

  const lockedTileIds = Array.isArray(src.lockedTileIds)
    ? src.lockedTileIds.filter((s) => typeof s === "string" && s.length > 0)
    : ["t-org-compliance-lock"];

  const policyApproverPair = Array.isArray(src.policyApproverPair)
    ? src.policyApproverPair.filter((s) => typeof s === "string" && s.length > 0)
    : [];

  const draftExposeRaw = src.draftExposePreset ?? rawPolicyObj.draftExposePreset;
  const draftExposePreset = isPlainObject(draftExposeRaw)
    ? {
        principal: asString(draftExposeRaw.principal),
        action: asString(draftExposeRaw.action),
        resource: asString(draftExposeRaw.resource),
        slice_id: asString(draftExposeRaw.slice_id),
      }
    : null;

  return {
    defaultPrincipal: asString(src.defaultPrincipal),
    defaultSymbol: asString(src.defaultSymbol),
    defaultTenant: asString(src.defaultTenant, "production") || "production",
    defaultRoute: asString(src.defaultRoute, "/") || "/",
    defaultExportDataset: asString(src.defaultExportDataset, "dataset") || "dataset",
    defaultDelegationId: asString(src.defaultDelegationId),
    defaultAgentPrincipal: asString(src.defaultAgentPrincipal),
    quickPeekWidgetMap: normalizeStringMap(src.quickPeekWidgetMap),
    quickPeekDefaultWidget: asString(src.quickPeekDefaultWidget),
    quickPeekFallbackTiles,
    policyPresets: normalizePolicyPresets(rawPolicyObj),
    draftSliceId: asString(src.draftSliceId ?? rawPolicyObj.draftSliceId),
    draftRemoveRuleRegex: asString(src.draftRemoveRuleRegex ?? rawPolicyObj.draftRemoveRuleRegex),
    draftExposePreset,
    draftViolationNamespace: asString(src.draftViolationNamespace, "other_slice") || "other_slice",
    policyApproverPair,
    mcpPresets: normalizeMcpPresets(src.mcpPresets),
    devHarnessDefaults: normalizeDevHarnessDefaults(src.devHarnessDefaults),
    tenants: normalizeTenants(src.tenants),
    workspaceLabels,
    defaultWorkspaceTiles,
    lockedTileIds,
    defaultWidgetEntries,
    sharedStylesheetUrl: asString(src.sharedStylesheetUrl, "/static/styles/portal.css") || "/static/styles/portal.css",
    telemetryEndpoint: asString(src.telemetryEndpoint, "/api/telemetry/rum") || "/api/telemetry/rum",
    opsServiceMetricsKey: asString(src.opsServiceMetricsKey),
    symbolPattern: asString(src.symbolPattern),
    featureFlags: normalizeFeatureFlags(src.featureFlags),
    demoMode: Boolean(src.demoMode),
  };
}

/**
 * Parse optional `<script id="portico-shell-config" type="application/json">` into a normalized config.
 */
export function readShellConfig(doc = globalThis.document) {
  if (!doc || typeof doc.getElementById !== "function") {
    return normalizeShellConfig({});
  }
  const el = doc.getElementById("portico-shell-config");
  if (!el || !el.textContent) {
    return normalizeShellConfig({});
  }
  try {
    return normalizeShellConfig(JSON.parse(el.textContent));
  } catch {
    return normalizeShellConfig({});
  }
}

/**
 * Resolve which widget ID a quick-peek item pins to, using exact match, longest prefix, or entity type.
 */
export function resolveQuickPeekWidget(item, config) {
  if (item?.pin_widget_id && typeof item.pin_widget_id === "string") {
    return item.pin_widget_id;
  }
  const map = config?.quickPeekWidgetMap || {};
  const itemId = typeof item?.id === "string" ? item.id : "";
  const entityType = typeof item?.entity_type === "string" ? item.entity_type : "";

  if (itemId && typeof map[itemId] === "string") {
    return map[itemId];
  }
  if (itemId) {
    let bestPrefix = "";
    let bestWidget = "";
    for (const [key, wid] of Object.entries(map)) {
      if (key.length > bestPrefix.length && itemId.startsWith(key)) {
        bestPrefix = key;
        bestWidget = wid;
      }
    }
    if (bestWidget) return bestWidget;
  }
  if (entityType) {
    if (typeof map[`type:${entityType}`] === "string") return map[`type:${entityType}`];
    if (typeof map[entityType] === "string") return map[entityType];
  }
  return config?.quickPeekDefaultWidget || "";
}

/**
 * Resolve topbar tenant badge metadata for a tenant ID from shell config.
 */
export function resolveTenantBadge(tenantId, config) {
  const defaultTenant = config?.defaultTenant || "production";
  if (!tenantId || tenantId === defaultTenant) {
    return { visible: false, label: "", badgeClass: "" };
  }
  const configured = config?.tenants?.[tenantId];
  if (configured) {
    return {
      visible: true,
      label: configured.label || tenantId.toUpperCase(),
      badgeClass: configured.badgeClass || "pill pill-info mono",
    };
  }
  return {
    visible: true,
    label: tenantId.toUpperCase(),
    badgeClass: "pill pill-info mono",
  };
}

/**
 * Escape HTML special characters for safe template interpolation.
 */
export function escapeHtml(v) {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Resolve active principal from element dataset, server-rendered document dataset,
 * URL query parameter, or shell config fallback.
 */
export function getActivePrincipal(config = {}, el = null) {
  const fromEl = el?.dataset?.principal?.trim();
  if (fromEl) return fromEl;
  const fromDoc = globalThis.document?.documentElement?.dataset?.principal?.trim();
  if (fromDoc) return fromDoc;
  if (typeof globalThis.window !== "undefined" && globalThis.window.location?.search) {
    const fromUrl = new URLSearchParams(globalThis.window.location.search).get("principal")?.trim();
    if (fromUrl) return fromUrl;
  }
  return config?.defaultPrincipal || "";
}

/**
 * Resolve active tenant from URL `?tenant=`, authoritative server-rendered `<html data-tenant-id>`,
 * `<html data-tenant>`, or shell config default (`"production"`). Never reads stale `localStorage`.
 */
export function getActiveTenant(config = {}) {
  const defaultTenant = config?.defaultTenant || "production";
  if (typeof globalThis.window !== "undefined" && globalThis.window.location?.search) {
    const fromUrl = new URLSearchParams(globalThis.window.location.search).get("tenant")?.trim();
    if (fromUrl) return fromUrl;
  }
  const ds = globalThis.document?.documentElement?.dataset;
  const fromDoc = ds?.tenantId?.trim() || ds?.tenant?.trim();
  if (fromDoc) return fromDoc;
  return defaultTenant;
}

/**
 * Snapshot of the active portal request context derived from the server-rendered document.
 */
export function getPortalContext(config = {}, el = null) {
  const defaultTenant = config?.defaultTenant || "production";
  const principal = getActivePrincipal(config, el);
  const tenant = getActiveTenant(config);
  const ds = globalThis.document?.documentElement?.dataset;
  return Object.freeze({
    principal,
    tenant,
    defaultTenant,
    isDefaultTenant: tenant === defaultTenant,
    readOnly: ds?.readOnly === "true",
    authSource: ds?.authSource || "",
  });
}

/**
 * Build a canonical API query string carrying `principal`, non-default `tenant`, and optional extras.
 */
export function buildApiQuery(config = {}, extra = {}, el = null) {
  const ctx = getPortalContext(config, el);
  const params = new URLSearchParams();
  if (ctx.principal) {
    params.set("principal", ctx.principal);
  }
  if (ctx.tenant && !ctx.isDefaultTenant) {
    params.set("tenant", ctx.tenant);
  }
  for (const [k, v] of Object.entries(extra || {})) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      params.set(k, String(v));
    }
  }
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

/**
 * Build canonical API request headers carrying `X-Portico-Tenant` and optional JWT Bearer auth.
 */
export function buildApiHeaders(config = {}, extra = {}) {
  const headers = { ...(extra || {}) };
  const tenant = getActiveTenant(config);
  if (tenant && !("X-Portico-Tenant" in headers) && !("x-portico-tenant" in headers)) {
    headers["X-Portico-Tenant"] = tenant;
  }
  try {
    if (
      typeof globalThis.sessionStorage !== "undefined" &&
      globalThis.sessionStorage.getItem("portico_jwt_mode") === "1"
    ) {
      const token = globalThis.sessionStorage.getItem("portico_jwt_token") || "";
      if (token && !("Authorization" in headers) && !("authorization" in headers)) {
        headers.Authorization = `Bearer ${token}`;
      }
    }
  } catch {
    /* ignore storage errors */
  }
  return headers;
}

/**
 * Build a portal navigation URL preserving `principal`, non-default `tenant`, `zen`, and extras.
 */
export function buildPortalHref(path, config = {}, extraParams = {}, el = null) {
  const ctx = getPortalContext(config, el);
  const baseOrigin =
    typeof globalThis.window !== "undefined" && globalThis.window.location?.origin
      ? globalThis.window.location.origin
      : "http://localhost";
  const url = new URL(path, baseOrigin);
  const currentParams =
    typeof globalThis.window !== "undefined" && globalThis.window.location?.search
      ? new URLSearchParams(globalThis.window.location.search)
      : new URLSearchParams();

  if (ctx.principal && !url.searchParams.has("principal")) {
    url.searchParams.set("principal", ctx.principal);
  }
  if (ctx.tenant && !ctx.isDefaultTenant && !url.searchParams.has("tenant")) {
    url.searchParams.set("tenant", ctx.tenant);
  }
  const zenVal = currentParams.get("zen");
  if (zenVal && !url.searchParams.has("zen")) {
    url.searchParams.set("zen", zenVal);
  }
  for (const [k, v] of Object.entries(extraParams || {})) {
    if (v !== null && v !== undefined && String(v) !== "") {
      url.searchParams.set(k, String(v));
    }
  }
  return `${url.pathname}${url.search}${url.hash}`;
}

/**
 * Generate a W3C Trace Context `traceparent` header value (`00-<32hex>-<16hex>-01`).
 */
export function generateTraceparent() {
  const hex = (bytes) => {
    const arr = new Uint8Array(bytes);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < bytes; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
  };
  return `00-${hex(16)}-${hex(8)}-01`;
}

/**
 * Install idempotent W3C `traceparent` header propagation on same-origin `/api/` and `/mfe/` fetches.
 */
export function installW3cTraceparentFetchHook(win = globalThis.window) {
  if (!win || typeof win.fetch !== "function" || win.__porticoTraceFetchInstalled) return;
  win.__porticoTraceFetchInstalled = true;
  const origFetch = win.fetch.bind(win);
  win.fetch = (input, init) => {
    try {
      const urlStr = typeof input === "string" ? input : input?.url || "";
      const origin = win.location?.origin || "";
      const isLocalApi =
        urlStr.startsWith("/api/") ||
        urlStr.startsWith("/mfe/") ||
        (origin && (urlStr.startsWith(`${origin}/api/`) || urlStr.startsWith(`${origin}/mfe/`)));
      if (isLocalApi) {
        const headers = new Headers(
          init?.headers || (typeof input !== "string" ? input?.headers : undefined),
        );
        if (!headers.has("traceparent")) {
          headers.set("traceparent", generateTraceparent());
        }
        return origFetch(input, { ...init, headers });
      }
    } catch {
      /* fall through to original fetch */
    }
    return origFetch(input, init);
  };
}

export function trapFocusKeydown(container, ev) {
  if (ev.key !== "Tab" || !container || container.hidden) return;
  const focusables = Array.from(
    container.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((el) => el.offsetParent !== null);
  if (focusables.length === 0) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (ev.shiftKey && document.activeElement === first) {
    ev.preventDefault();
    last.focus();
  } else if (!ev.shiftKey && document.activeElement === last) {
    ev.preventDefault();
    first.focus();
  }
}

export const SLOT_SKELETON_HTML = `<div class="portico-slot-skeleton" aria-busy="true" aria-label="Loading portlet">
  <div class="portico-skel-bar" style="width:42%;"></div>
  <div class="portico-skel-bar" style="width:100%;height:16px;"></div>
  <div class="portico-skel-bar" style="width:84%;"></div>
  <div class="portico-skel-bar" style="width:68%;"></div>
</div>`;

let _urlSyncTimer = null;
const _pendingUrlParams = new Map();

export function syncUrlParamsDebounced(updates, delayMs = 80) {
  for (const [k, v] of Object.entries(updates || {})) {
    _pendingUrlParams.set(k, v);
  }
  clearTimeout(_urlSyncTimer);
  _urlSyncTimer = setTimeout(() => {
    try {
      const u = new URL(window.location.href);
      for (const [k, v] of _pendingUrlParams.entries()) {
        if (v === null || v === undefined || v === "" || v === "ALL") {
          u.searchParams.delete(k);
        } else {
          u.searchParams.set(k, String(v));
        }
      }
      _pendingUrlParams.clear();
      window.history.replaceState(null, "", u.toString());
    } catch {
      /* ignore URL sync error */
    }
  }, delayMs);
}

/** Exported via Import Map (`@portico/shell`) for pure-Roc Web Components needing HTTP POST. */
export function postJson(url, bodyJson, onOk, onErr) {
  const headers = buildApiHeaders({}, { "Content-Type": "application/json" });
  fetch(url, {
    method: "POST",
    headers,
    body: bodyJson,
  })
    .then(async (res) => {
      const text = await res.text();
      if (!res.ok) throw new Error(text || `HTTP ${res.status}`);
      onOk(text);
    })
    .catch((err) => onErr(String(err?.message ?? err)));
}

let toastTimer = null;

const TOAST_SEVERITIES = new Set(["info", "success", "warning", "critical", "danger"]);

function sanitizeRelativeLink(rawLink) {
  if (typeof rawLink !== "string") return "";
  const trimmed = rawLink.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) return "";
  return trimmed;
}

function appendPrincipalParam(relativeLink, principal) {
  if (!relativeLink || !principal || /[?&]principal=/.test(relativeLink)) return relativeLink;
  const sep = relativeLink.includes("?") ? "&" : "?";
  return `${relativeLink}${sep}principal=${encodeURIComponent(principal)}`;
}

/**
 * Display a portal toast message, optionally with a clickable same-origin action link
 * or an interactive `#btn-toast-undo` action button (zero inline event handlers).
 */
export function showToast(msg, opts = {}) {
  const doc = opts.doc || globalThis.document;
  const toastEl = opts.toastEl || doc?.getElementById?.("portico-toast");
  if (!toastEl || !doc) return;
  toastEl.replaceChildren();
  const rawSeverity = typeof opts.severity === "string" ? opts.severity.trim().toLowerCase() : "";
  const severity = TOAST_SEVERITIES.has(rawSeverity) ? rawSeverity : "";
  if (typeof toastEl.setAttribute === "function") {
    toastEl.setAttribute("role", "status");
    toastEl.setAttribute(
      "aria-live",
      severity === "critical" || severity === "danger" ? "assertive" : "polite",
    );
    if (severity) {
      toastEl.setAttribute("data-severity", severity);
    } else if (typeof toastEl.removeAttribute === "function") {
      toastEl.removeAttribute("data-severity");
    }
  } else if (toastEl.dataset) {
    toastEl.dataset.severity = severity;
  }
  const span = doc.createElement("span");
  span.className = "portico-toast-text";
  span.textContent = msg;
  toastEl.appendChild(span);
  const safeLink = sanitizeRelativeLink(opts.link || opts.actionHref || "");
  const TOAST_DEFAULT_DURATION_MS = 3600;
  const TOAST_UNDO_DURATION_MS = 5000;
  const TOAST_URGENT_DURATION_MS = 5500;
  const durationMs =
    opts.durationMs ||
    (typeof opts.onUndo === "function"
      ? TOAST_UNDO_DURATION_MS
      : safeLink || severity === "critical" || severity === "danger"
        ? TOAST_URGENT_DURATION_MS
        : TOAST_DEFAULT_DURATION_MS);
  if (safeLink) {
    const actionLink = doc.createElement("a");
    actionLink.className = "portico-toast-action-link";
    actionLink.id = "portico-toast-action-link";
    actionLink.href = safeLink;
    if (typeof actionLink.setAttribute === "function") {
      actionLink.setAttribute("href", safeLink);
    }
    actionLink.textContent = opts.actionLabel || "Open";
    actionLink.addEventListener("click", () => {
      clearTimeout(toastTimer);
      toastEl.hidden = true;
    });
    toastEl.appendChild(actionLink);
  }
  if (typeof opts.onUndo === "function") {
    const undoBtn = doc.createElement("button");
    undoBtn.type = "button";
    undoBtn.className = "portico-toast-undo-btn";
    undoBtn.id = "btn-toast-undo";
    undoBtn.textContent = opts.undoLabel || "Undo";
    undoBtn.addEventListener("click", () => {
      clearTimeout(toastTimer);
      toastEl.hidden = true;
      try {
        opts.onUndo();
      } catch {
        /* ignore undo callback error */
      }
    });
    toastEl.appendChild(undoBtn);
  }
  toastEl.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.hidden = true;
  }, durationMs);
}

/**
 * Normalize a `notification_pushed` SSE payload and format a crisp `[title] — [message]` toast string.
 */
export function formatNotificationPushedToast(payload) {
  const src = isPlainObject(payload) ? payload : {};
  const id = asString(src.id).trim() || `sse-notif-${Date.now()}`;
  const rawSeverity = asString(src.severity, "info").trim().toLowerCase();
  const severity = TOAST_SEVERITIES.has(rawSeverity) ? rawSeverity : "info";
  const category = asString(src.category, "lifecycle").trim() || "lifecycle";
  const title = asString(src.title).trim();
  const message = asString(src.message || src.body).trim();
  const link = sanitizeRelativeLink(src.link || src.route || "");
  const text =
    title && message ? `${title} — ${message}` : title || message || "Portal notification";
  return { id, severity, category, title, message, link, text };
}

/**
 * Handle an incoming `notification_pushed` portal SSE event:
 * 1. Pops an accessible `showToast` with `[title] — [message]` and optional clickable link.
 * 2. Dispatches `portico.event.v1.notification_pushed` for the Unified Notification Center.
 * 3. Updates `#portico-notif-badge` (or `#notif-badge`) immediately when no drawer listener already did.
 */
export function handleNotificationPushedEvent(payload, opts = {}) {
  const doc = opts.doc || globalThis.document;
  const win = opts.win || globalThis.window;
  const principal = typeof opts.principal === "string" ? opts.principal : "";
  const formatted = formatNotificationPushedToast(payload);
  const resolvedLink = appendPrincipalParam(formatted.link, principal);
  const detail = {
    ...formatted,
    link: formatted.link,
    resolvedLink,
    via: asString(opts.via, "sse") || "sse",
    __handledByCenter: false,
  };

  const toastFn = typeof opts.showToastFn === "function" ? opts.showToastFn : showToast;
  toastFn(formatted.text, {
    doc,
    toastEl: opts.toastEl,
    severity: formatted.severity,
    link: resolvedLink,
    actionLabel: opts.actionLabel || "Open",
    durationMs: opts.durationMs,
  });

  if (win && typeof win.dispatchEvent === "function") {
    const ev =
      typeof globalThis.CustomEvent === "function"
        ? new globalThis.CustomEvent("portico.event.v1.notification_pushed", { detail })
        : { type: "portico.event.v1.notification_pushed", detail };
    win.dispatchEvent(ev);
  }

  if (!detail.__handledByCenter && opts.updateBadge !== false && doc?.getElementById) {
    const badge = doc.getElementById("portico-notif-badge") || doc.getElementById("notif-badge");
    if (badge) {
      const current = Number.parseInt(badge.dataset?.count ?? badge.textContent ?? "0", 10);
      const next = (Number.isNaN(current) ? 0 : current) + 1;
      badge.textContent = String(next);
      if (badge.dataset) {
        badge.dataset.count = String(next);
      } else if (typeof badge.setAttribute === "function") {
        badge.setAttribute("data-count", String(next));
      }
    }
  }

  if (typeof opts.onRefresh === "function") {
    opts.onRefresh(detail);
  }

  return detail;
}

let activeZoomSlot = null;

export function getActiveZoomSlot() {
  return activeZoomSlot;
}

export function setMaximized(slot, maximize) {
  const backdrop = document.getElementById("portico-zoom-backdrop");
  if (activeZoomSlot && activeZoomSlot !== slot) {
    setMaximized(activeZoomSlot, false);
  }
  const apply = () => {
    slot.classList.toggle("is-maximized", maximize);
    const widget =
      slot.querySelector(".portico-slot-content > *") || slot.querySelector(".portico-slot-body > *");
    if (widget) widget.setAttribute("display-mode", maximize ? "maximized" : "compact");
    const btn = slot.querySelector("[data-slot-zoom]");
    if (btn) btn.textContent = maximize ? "Restore (Esc)" : "Maximize";
    if (backdrop) backdrop.hidden = !maximize;
    activeZoomSlot = maximize ? slot : null;
  };
  if (typeof document.startViewTransition === "function") {
    document.startViewTransition(apply);
  } else {
    apply();
  }
}

/**
 * Pure incremental Server-Sent Events (SSE) chunk parser for `POST /api/copilot/chat/stream`.
 * Splits complete double-newline frames, parses `event:` and `data:` lines (decoding JSON when valid),
 * ignores keepalive comments, and returns any trailing incomplete frame as `remainder`.
 */
export function parseCopilotSseChunk(buffer) {
  const normalized = String(buffer ?? "").replace(/\r\n/g, "\n");
  const frames = normalized.split("\n\n");
  const remainder = frames.pop() ?? "";
  const events = [];

  for (const frame of frames) {
    if (!frame.trim()) continue;
    let eventName = "message";
    const dataLines = [];
    for (const line of frame.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      const colonIdx = line.indexOf(":");
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "event") {
        eventName = value.trim() || "message";
      } else if (field === "data") {
        dataLines.push(value);
      }
    }
    if (dataLines.length === 0) continue;
    const rawData = dataLines.join("\n");
    let data = rawData;
    try {
      data = JSON.parse(rawData);
    } catch {
      /* retain raw string payload when data is non-JSON */
    }
    events.push({ event: eventName, data });
  }

  return { events, remainder };
}

function firstFiniteNumber(...candidates) {
  for (const raw of candidates) {
    if (raw === null || raw === undefined || raw === "") continue;
    const n = Number(raw);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

/**
 * Pure brand-neutral normalizer for `/api/ops/summary` `governance_telemetry` payloads.
 * Produces KPI display strings, summary pill tone (`pill-success` when `critical_drift_total === 0`,
 * `pill-danger` when `> 0`), and sanitized per-contract table row view models.
 */
export function normalizeGovernanceTelemetry(raw) {
  if (!isPlainObject(raw)) {
    return {
      available: false,
      activeContractsText: "—",
      criticalDriftText: "—",
      criticalDriftTotal: 0,
      avgDqText: "—",
      dataProductsText: "—",
      subscriptionsText: "—",
      pillText: "contracts: — · drift: —",
      pillClass: "pill pill-primary mono",
      contracts: [],
    };
  }

  const rawContracts = Array.isArray(raw.contracts) ? raw.contracts : [];
  const contracts = rawContracts
    .filter((item) => isPlainObject(item))
    .map((c) => {
      const label =
        asString(
          c.name ||
            c.title ||
            c.contract_id ||
            c.contractId ||
            c.id ||
            c.asset_id ||
            c.assetId ||
            c.dataset_id ||
            c.datasetId,
        ).trim() || "—";
      const assetId = asString(
        c.asset_id || c.assetId || c.dataset_id || c.datasetId || c.dataset || "",
      ).trim();
      const version = asString(c.version || c.contract_version || "—").trim() || "—";
      const dqScore = firstFiniteNumber(c.dq_score, c.dqScore, c.quality_score);
      const dqPct = dqScore === null ? 0 : Math.round(Math.max(0, Math.min(100, dqScore)));
      const dqText = dqScore === null ? "—" : `${dqScore.toFixed(1)}%`;
      const dqBarClass = dqScore === null ? "" : dqPct < 80 ? "is-high" : dqPct < 95 ? "is-med" : "";
      const cdeCount = Array.isArray(c.cdes)
        ? c.cdes.length
        : (firstFiniteNumber(c.cde_count, c.cdeCount, c.cdes) ?? 0);
      const explicitDrift = firstFiniteNumber(
        c.critical_drift,
        c.critical_drift_count,
        c.criticalCount,
        c.drift_count,
      );
      const criticalDrift =
        explicitDrift !== null
          ? Math.max(0, Math.round(explicitDrift))
          : c.has_critical_drift || c.hasCriticalDrift
            ? 1
            : 0;
      const warningDrift = Math.max(
        0,
        Math.round(
          firstFiniteNumber(c.warning_drift, c.warning_drift_count, c.warningCount) ?? 0,
        ),
      );
      const cedarAligned =
        typeof c.cedar_aligned === "boolean"
          ? c.cedar_aligned
          : typeof c.cedarAligned === "boolean"
            ? c.cedarAligned
            : criticalDrift === 0;

      let alignmentLabel = "ALIGNED";
      let alignmentClass = "pill pill-success mono";
      if (criticalDrift > 0 || !cedarAligned) {
        alignmentLabel = criticalDrift > 0 ? `DRIFT (${criticalDrift})` : "DRIFT";
        alignmentClass = "pill pill-danger mono";
      } else if (warningDrift > 0) {
        alignmentLabel = `WARN (${warningDrift})`;
        alignmentClass = "pill pill-warning mono";
      }

      return {
        label,
        assetId: assetId && assetId !== label ? assetId : "",
        version,
        dqScore,
        dqPct,
        dqText,
        dqBarClass,
        cdeCount: Math.max(0, Math.round(cdeCount)),
        criticalDrift,
        warningDrift,
        cedarAligned,
        alignmentLabel,
        alignmentClass,
      };
    });

  const inferredActive = rawContracts.filter(
    (c) => isPlainObject(c) && asString(c.status, "active").trim().toLowerCase() === "active",
  ).length;
  const activeContractsNum = firstFiniteNumber(
    raw.active_contracts,
    raw.contracts_active,
    raw.active_contracts_total,
    contracts.length > 0 ? inferredActive : null,
  );
  const inferredDrift = contracts.reduce((acc, c) => acc + c.criticalDrift, 0);
  const criticalDriftTotal = Math.max(
    0,
    Math.round(
      firstFiniteNumber(
        raw.critical_drift_total,
        raw.critical_drift_count,
        raw.critical_drifts,
        inferredDrift,
      ) ?? 0,
    ),
  );
  const scoredContracts = contracts.filter((c) => c.dqScore !== null);
  const inferredAvgDq =
    scoredContracts.length > 0
      ? scoredContracts.reduce((acc, c) => acc + c.dqScore, 0) / scoredContracts.length
      : null;
  const avgDqNum = firstFiniteNumber(
    raw.avg_dq_score,
    raw.average_dq_score,
    raw.dq_score_avg,
    inferredAvgDq,
  );
  const dataProductsNum = firstFiniteNumber(
    raw.data_products_total,
    raw.data_products,
    raw.products_total,
    raw.published_products,
    raw.marketplace_products,
  );
  const subscriptionsNum = firstFiniteNumber(
    raw.marketplace_subscriptions,
    raw.active_subscriptions,
    raw.subscriptions_total,
    raw.subscriptions_active,
    raw.subscriptions,
  );

  const activeContractsText =
    activeContractsNum === null ? "—" : String(Math.round(activeContractsNum));
  const criticalDriftText = String(criticalDriftTotal);
  const avgDqText = avgDqNum === null ? "—" : `${avgDqNum.toFixed(1)}%`;
  const dataProductsText =
    dataProductsNum === null ? "—" : String(Math.round(dataProductsNum));
  const subscriptionsText =
    subscriptionsNum === null ? "—" : String(Math.round(subscriptionsNum));

  const pillClass =
    criticalDriftTotal === 0 ? "pill pill-success mono" : "pill pill-danger mono";
  const pillText =
    criticalDriftTotal === 0
      ? `aligned · ${activeContractsText} active · 0 drift`
      : `${criticalDriftTotal} critical drift · ${activeContractsText} active`;

  return {
    available: true,
    activeContractsText,
    criticalDriftText,
    criticalDriftTotal,
    avgDqText,
    dataProductsText,
    subscriptionsText,
    pillText,
    pillClass,
    contracts,
  };
}

/**
 * Return the live evaluated feature flag map (`{ [flagKey]: boolean }`) for the current session.
 */
export function getFeatureFlags(config) {
  if (
    typeof globalThis.window !== "undefined" &&
    globalThis.window.__porticoFeatureFlags &&
    isPlainObject(globalThis.window.__porticoFeatureFlags)
  ) {
    return { ...globalThis.window.__porticoFeatureFlags };
  }
  if (config && isPlainObject(config.featureFlags)) {
    return { ...config.featureFlags };
  }
  return { ...readShellConfig().featureFlags };
}

/**
 * Evaluate a single feature flag key synchronously from the active portal session map.
 */
export function isFeatureEnabled(key, fallback = false, config) {
  if (typeof key !== "string" || !key.trim()) return Boolean(fallback);
  const flags = getFeatureFlags(config);
  const k = key.trim();
  if (Object.prototype.hasOwnProperty.call(flags, k)) {
    return Boolean(flags[k]);
  }
  return Boolean(fallback);
}

/**
 * Apply evaluated feature flags to declarative `[data-feature-flag]` elements and root
 * visibility attributes (`data-ff-copilot`, `data-ff-xmla`) with zero layout flicker.
 */
export function applyDeclarativeFeatureFlags(flags, root = globalThis.document) {
  if (!root || !isPlainObject(flags)) return;
  const docEl = root.documentElement || globalThis.document?.documentElement;
  if (docEl && Object.prototype.hasOwnProperty.call(flags, "ui.copilot_drawer")) {
    docEl.dataset.ffCopilot = flags["ui.copilot_drawer"] ? "on" : "off";
  }
  if (typeof root.querySelectorAll === "function") {
    root.querySelectorAll("[data-feature-flag]").forEach((el) => {
      const key = el.getAttribute("data-feature-flag");
      if (!key || !Object.prototype.hasOwnProperty.call(flags, key)) return;
      const enabled = Boolean(flags[key]);
      if (enabled) {
        el.removeAttribute("data-feature-disabled");
        if (el.dataset.featureHid === "true") {
          el.hidden = false;
          delete el.dataset.featureHid;
        }
      } else {
        el.setAttribute("data-feature-disabled", "true");
        if (!el.hidden) {
          el.hidden = true;
          el.dataset.featureHid = "true";
        }
      }
    });
    if (Object.prototype.hasOwnProperty.call(flags, "ui.semantic.xmla_playground")) {
      root.querySelectorAll('[data-screen="semantic-layer"]').forEach((el) => {
        el.dataset.ffXmla = flags["ui.semantic.xmla_playground"] ? "on" : "off";
      });
    }
  }
}

/**
 * Render escaped HTML rows for `#ops-gov-contracts-body` (zero inline event handlers).
 */
export function renderGovernanceContractsRowsHtml(contracts, available = true) {
  if (!available) {
    return `<tr><td colspan="5" class="text-muted">Governance telemetry not reported by this portal extension.</td></tr>`;
  }
  if (!Array.isArray(contracts) || contracts.length === 0) {
    return `<tr><td colspan="5" class="text-muted">No active data contracts registered.</td></tr>`;
  }
  return contracts
    .map((c) => {
      const sub = c.assetId
        ? `<div class="text-muted" style="font-size:10px;">${escapeHtml(c.assetId)}</div>`
        : "";
      const dqCell =
        c.dqScore === null
          ? `<span class="mono text-muted">—</span>`
          : `<span class="portico-bar-cell"><span class="portico-bar-track" role="progressbar" aria-valuenow="${c.dqPct}" aria-valuemin="0" aria-valuemax="100" aria-label="DQ Score ${escapeHtml(c.dqText)}"><span class="portico-bar-fill ${c.dqBarClass}" style="width:${c.dqPct}%;"></span></span><span class="mono">${escapeHtml(c.dqText)}</span></span>`;
      return `<tr>
        <th scope="row" class="mono"><strong>${escapeHtml(c.label)}</strong>${sub}</th>
        <td class="mono">${escapeHtml(c.version)}</td>
        <td>${dqCell}</td>
        <td class="mono">${Number(c.cdeCount || 0)}</td>
        <td><span class="${c.alignmentClass}">${escapeHtml(c.alignmentLabel)}</span></td>
      </tr>`;
    })
    .join("");
}

/**
 * Render Markdown text into strict-CSP, XSS-safe HTML supporting GFM tables,
 * headings, horizontal rules, fenced code blocks, lists, blockquotes, bold,
 * italic, inline code, and safe relative/http(s) links.
 */
export function renderSafeMarkdown(raw) {
  const src = String(raw ?? "").replace(/\r\n?/g, "\n").trim();
  if (!src) return "";

  // 1. Extract fenced code blocks before inline/block parsing
  const codeBlocks = [];
  const withPlaceholders = src.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
    const idx = codeBlocks.length;
    const langAttr = lang ? ` data-code-lang="${escapeHtml(lang)}"` : "";
    codeBlocks.push(
      `<pre class="portico-md-pre"${langAttr}><code class="mono">${escapeHtml(code.replace(/\n$/, ""))}</code></pre>`,
    );
    return `\n@@CODEBLOCK_${idx}@@\n`;
  });

  const renderInline = (text) => {
    // Extract inline code spans first so markdown markers inside `code` are untouched
    const inlineCodes = [];
    let s = escapeHtml(text).replace(/`([^`\n]+)`/g, (_, code) => {
      const idx = inlineCodes.length;
      inlineCodes.push(`<code class="portico-md-code mono">${code}</code>`);
      return `@@IC_${idx}@@`;
    });
    // Safe links: [label](url) — allow only relative '/' or http(s):// URLs
    s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, url) => {
      const safe = /^(\/|https?:\/\/)/i.test(url);
      if (!safe) return label;
      const target = /^https?:\/\//i.test(url) ? ' target="_blank" rel="noopener noreferrer"' : "";
      return `<a class="portico-md-link" href="${url}"${target}>${label}</a>`;
    });
    // Bold (**text** or __text__)
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/__([^_]+)__/g, "<strong>$1</strong>");
    // Italic (*text*)
    s = s.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");
    // Restore inline code spans
    s = s.replace(/@@IC_(\d+)@@/g, (_, idx) => inlineCodes[Number(idx)] || "");
    return s;
  };

  const splitTableRow = (line) =>
    line
      .trim()
      .replace(/^\|/, "")
      .replace(/\|$/, "")
      .split("|")
      .map((cell) => cell.trim());

  const isTableSeparator = (line) =>
    /^\s*\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/.test(line);

  const lines = withPlaceholders.split("\n");
  const out = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Code block placeholder
    const cbMatch = /^@@CODEBLOCK_(\d+)@@$/.exec(trimmed);
    if (cbMatch) {
      out.push(codeBlocks[Number(cbMatch[1])] || "");
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      out.push('<hr class="portico-md-hr" />');
      i += 1;
      continue;
    }

    // Heading (# .. ####)
    const hMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (hMatch) {
      const level = Math.min(hMatch[1].length + 2, 6);
      out.push(`<h${level} class="portico-md-h portico-md-h${hMatch[1].length}">${renderInline(hMatch[2])}</h${level}>`);
      i += 1;
      continue;
    }

    // GFM Table (header row + separator row + body rows)
    if (trimmed.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(line);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].trim().includes("|") && !/^@@CODEBLOCK_\d+@@$/.test(lines[i].trim())) {
        bodyRows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join("")}</tr></thead>`;
      const tbody = `<tbody>${bodyRows
        .map((r) => `<tr>${headers.map((_, ci) => `<td>${renderInline(r[ci] ?? "")}</td>`).join("")}</tr>`)
        .join("")}</tbody>`;
      out.push(`<div class="portico-md-table-wrap"><table class="portico-md-table">${thead}${tbody}</table></div>`);
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      out.push(`<blockquote class="portico-md-quote">${quoteLines.map(renderInline).join("<br />")}</blockquote>`);
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].trim().replace(/^[-*+]\s+/, ""));
        i += 1;
      }
      out.push(`<ul class="portico-md-list">${items.map((it) => `<li>${renderInline(it)}</li>`).join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
        i += 1;
      }
      out.push(`<ol class="portico-md-list">${items.map((it) => `<li>${renderInline(it)}</li>`).join("")}</ol>`);
      continue;
    }

    // Paragraph (collect consecutive plain lines)
    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^@@CODEBLOCK_\d+@@$/.test(lines[i].trim()) &&
      !/^(#{1,4})\s+/.test(lines[i].trim()) &&
      !/^(-{3,}|\*{3,}|_{3,})$/.test(lines[i].trim()) &&
      !/^[-*+]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim()) &&
      !lines[i].trim().startsWith(">") &&
      !(lines[i].trim().includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    if (paraLines.length) {
      out.push(`<p class="portico-md-p">${paraLines.map(renderInline).join("<br />")}</p>`);
    }
  }

  return out.join("");
}

/**
 * Zero-reload in-place refresh of `<main id="portico-main-content">`.
 * Preserves scroll position, open `<details>` panels, open drawers (Envoy, Guided Demo),
 * and active toasts; dispatches `portico:morphed` so Markdown/widgets re-hydrate cleanly.
 * Falls back to `window.location.reload()` only if fetch or main landmark parsing fails.
 */
export async function refreshMainFragment(opts = {}) {
  const mainEl = document.getElementById("portico-main-content");
  if (!mainEl || typeof DOMParser === "undefined") {
    window.location.reload();
    return false;
  }

  const savedScrollY = window.scrollY;
  const openDetailIds = new Set();
  const openDetailSummaries = new Set();
  mainEl.querySelectorAll("details[open]").forEach((det) => {
    if (det.id) {
      openDetailIds.add(det.id);
    } else {
      const sum = det.querySelector(":scope > summary")?.textContent?.trim();
      if (sum) openDetailSummaries.add(sum);
    }
  });

  const targetUrl = opts.url || window.location.href;
  try {
    const resp = await fetch(targetUrl, {
      method: "GET",
      headers: {
        Accept: "text/html",
        "X-Portico-Fragment": "main",
      },
      credentials: "same-origin",
    });
    if (!resp.ok) {
      window.location.reload();
      return false;
    }
    const html = await resp.text();
    const doc = new DOMParser().parseFromString(html, "text/html");
    const nextMain = doc.getElementById("portico-main-content");
    if (!nextMain) {
      window.location.reload();
      return false;
    }

    mainEl.innerHTML = nextMain.innerHTML;

    if (opts.preserveDetails !== false) {
      mainEl.querySelectorAll("details").forEach((det) => {
        if (det.id && openDetailIds.has(det.id)) {
          det.open = true;
          return;
        }
        const sum = det.querySelector(":scope > summary")?.textContent?.trim();
        if (sum && openDetailSummaries.has(sum)) {
          det.open = true;
        }
      });
    }

    document.dispatchEvent(new CustomEvent("portico:morphed", { detail: { target: mainEl, url: targetUrl } }));
    if (opts.preserveScroll !== false) {
      window.requestAnimationFrame(() => window.scrollTo(0, savedScrollY));
    }
    return true;
  } catch {
    window.location.reload();
    return false;
  }
}

/**
 * Accessible inline `<dialog>` text input prompt (replaces blocking `window.prompt()`).
 */
export function promptTextModal({
  title = "Enter Value",
  label = "Name",
  placeholder = "",
  initialValue = "",
  confirmLabel = "Create",
} = {}) {
  return new Promise((resolve) => {
    if (typeof document === "undefined") {
      resolve(null);
      return;
    }
    const dlg = document.createElement("dialog");
    dlg.className = "portico-modal-dialog";
    dlg.setAttribute("aria-label", title);
    dlg.style.maxWidth = "400px";
    dlg.style.width = "92vw";
    dlg.innerHTML =
      `<form method="dialog" class="w-stack" style="gap:10px;">` +
      `<div class="w-row"><strong style="font-size:14px;">${escapeHtml(title)}</strong>` +
      `<button type="button" data-prompt-cancel class="btn btn-sm">Cancel</button></div>` +
      `<label class="w-stack" style="gap:4px;font-size:12px;">` +
      `<span class="text-muted">${escapeHtml(label)}</span>` +
      `<input type="text" data-prompt-input class="input" value="${escapeHtml(initialValue)}" placeholder="${escapeHtml(placeholder)}" required />` +
      `</label>` +
      `<div class="w-inline" style="justify-content:flex-end;gap:6px;">` +
      `<button type="button" data-prompt-cancel class="btn btn-sm">Cancel</button>` +
      `<button type="submit" class="btn btn-sm btn-primary">${escapeHtml(confirmLabel)}</button>` +
      `</div></form>`;

    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      dlg.remove();
      resolve(val);
    };

    const form = dlg.querySelector("form");
    const input = dlg.querySelector("[data-prompt-input]");
    dlg.querySelectorAll("[data-prompt-cancel]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (dlg.open) dlg.close();
        finish(null);
      });
    });
    form?.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const val = (input?.value || "").trim();
      if (dlg.open) dlg.close();
      finish(val || null);
    });
    dlg.addEventListener("cancel", (ev) => {
      ev.preventDefault();
      if (dlg.open) dlg.close();
      finish(null);
    });

    document.body.appendChild(dlg);
    if (typeof dlg.showModal === "function") {
      dlg.showModal();
    } else {
      dlg.setAttribute("open", "true");
    }
    input?.focus();
    input?.select();
  });
}
