// Zero-dependency Polyglot HTMX / Datastar Hypermedia Fragment Slot (`<portico-render-slot>`).
// - Initial SSR hydration from `<template data-pt-ssr>` (zero FOUC, zero initial round-trip)
//   with automatic client fetch fallback when mounted dynamically (e.g. on `/workspace`).
// - Declarative HTMX-style fragment requests (`data-pt-get`, `data-pt-post`, `data-pt-target`,
//   `data-pt-swap="innerHTML|outerHTML|beforeend|afterbegin|morph"`) with strict `/mfe/` origin guard.
// - Datastar-style SSE HTML fragment patching (`sse="/mfe/<slice>/sse"`, `event: portico-patch-elements`).
// - Strict HTML fragment sanitizer (strips `<script>`, `<iframe>`, `on*=` handlers, `javascript:` URLs).
// - Fail-closed resilience boundary: timeout watchdog, partial degradation banner (preserving valid DOM
//   on SSE/action hiccups), complete fail-closed fallback card on fatal errors, circuit breaker, and recovery.
// - Bidirectional Portico Portal Event Bus bridge (`data-pt-emit`, `principal_changed`, `revocation_changed`, `symbol_selected`).

import {
  SLOT_HEALTH,
  classifyHttpStatus,
  createSlotResilienceMachine,
  buildFailClosedCardHtml,
  buildDegradedBannerHtml,
} from "./portico-slot-resilience.js";

const FORBIDDEN_TAGS = new Set([
  "script",
  "iframe",
  "object",
  "embed",
  "link",
  "base",
  "meta",
  "applet",
  "frame",
  "frameset",
]);

const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href"]);

/**
 * Validates that a fragment/SSE endpoint is a safe same-origin `/mfe/` path.
 * Rejects absolute URLs, protocol-relative URLs, path traversal, and control chars.
 */
export function validateMfeUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed.startsWith("/mfe/")) return null;
  if (trimmed.startsWith("//") || trimmed.includes("://")) return null;
  if (/[\r\n\0]/.test(trimmed)) return null;
  const pathOnly = trimmed.split(/[?#]/, 1)[0];
  const segments = pathOnly.split("/");
  if (segments.some((seg) => seg === ".." || seg === ".")) return null;
  return trimmed;
}

/**
 * Appends active portal context (`principal`, `symbol`, `channel`, `display_mode`)
 * onto a validated `/mfe/` URL without overriding params already present in the URL.
 */
export function appendContextParams(rawUrl, ctx = {}) {
  const valid = validateMfeUrl(rawUrl);
  if (!valid) return null;
  const parsed = new URL(valid, "http://portico.local");
  const defaults = [
    ["principal", ctx.principal],
    ["symbol", ctx.symbol],
    ["channel", ctx.channel],
    ["display_mode", ctx.displayMode],
  ];
  for (const [k, v] of defaults) {
    if (v != null && String(v).length > 0 && !parsed.searchParams.has(k)) {
      parsed.searchParams.set(k, String(v));
    }
  }
  return `${parsed.pathname}${parsed.search}`;
}

/**
 * Checks whether a URL attribute value is safe (disallows `javascript:`, `vbscript:`, `data:text/html`).
 */
export function isSafeAttrUrl(value) {
  const normalized = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f\s]+/g, "")
    .toLowerCase();
  if (
    normalized.startsWith("javascript:") ||
    normalized.startsWith("vbscript:") ||
    normalized.startsWith("data:text/html") ||
    normalized.startsWith("data:application/xhtml")
  ) {
    return false;
  }
  return true;
}

/**
 * Pure string-level sanitizer used in non-DOM / Node contexts AND as a defense-in-depth
 * pre-pass before DOM template parsing. Strips forbidden elements, inline `on*` handlers,
 * and dangerous URI schemes while keeping safe HTML + `data-pt-*` attributes intact.
 */
export function sanitizeFragmentHtml(rawHtml) {
  if (typeof rawHtml !== "string" || rawHtml.length === 0) return "";
  let out = rawHtml;
  // Strip paired forbidden elements and their contents.
  for (const tag of FORBIDDEN_TAGS) {
    const paired = new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}\\s*>`, "gi");
    const single = new RegExp(`<${tag}\\b[^>]*\\/?>`, "gi");
    out = out.replace(paired, "").replace(single, "");
  }
  // Strip inline event handlers (`onclick=...`, `onerror=...`, etc.).
  out = out.replace(
    /\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,
    "",
  );
  // Neutralize javascript:/vbscript:/data:text/html in URL attributes.
  out = out.replace(
    /\s+(href|src|action|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi,
    (match, attrName, dq, sq) => {
      const val = dq !== undefined ? dq : sq;
      return isSafeAttrUrl(val) ? match : ` ${attrName}="#"`;
    },
  );
  return out;
}

/**
 * DOM-level sanitizer pass operating on a parsed `<template>` DocumentFragment.
 */
function sanitizeDomTree(root) {
  const stack = [root];
  while (stack.length > 0) {
    const parent = stack.pop();
    const children = Array.from(parent.childNodes || []);
    for (const node of children) {
      if (node.nodeType === 1) {
        const tag = String(node.tagName || "").toLowerCase();
        if (FORBIDDEN_TAGS.has(tag)) {
          node.remove();
          continue;
        }
        const attrs = Array.from(node.attributes || []);
        for (const attr of attrs) {
          const name = attr.name.toLowerCase();
          if (name.startsWith("on")) {
            node.removeAttribute(attr.name);
            continue;
          }
          if (URL_ATTRS.has(name) && !isSafeAttrUrl(attr.value)) {
            node.removeAttribute(attr.name);
          }
        }
        stack.push(node);
      }
    }
  }
}

/**
 * Parses a Datastar-style SSE `portico-patch-elements` event payload.
 * Accepts either:
 *   1. JSON: `{"selector":"#desk-live-ticker","mode":"morph","html":"<span>...</span>"}`
 *   2. Datastar multi-line format:
 *        selector #desk-live-ticker
 *        mode morph
 *        elements <span>...</span>
 */
export function parseDatastarPatch(rawData) {
  if (typeof rawData !== "string") return null;
  const trimmed = rawData.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed);
      if (typeof obj.html === "string" || typeof obj.elements === "string") {
        return {
          selector: typeof obj.selector === "string" ? obj.selector.trim() : "",
          mode: normalizeSwapMode(obj.mode || obj.swap || "morph"),
          html: typeof obj.html === "string" ? obj.html : obj.elements,
        };
      }
    } catch {
      return null;
    }
  }

  let selector = "";
  let mode = "morph";
  const htmlLines = [];
  for (const line of rawData.split(/\r?\n/)) {
    if (line.startsWith("selector ")) {
      selector = line.slice("selector ".length).trim();
    } else if (line.startsWith("mode ")) {
      mode = normalizeSwapMode(line.slice("mode ".length).trim());
    } else if (line.startsWith("elements ")) {
      htmlLines.push(line.slice("elements ".length));
    }
  }
  if (htmlLines.length === 0) return null;
  return { selector, mode, html: htmlLines.join("\n") };
}

export function normalizeSwapMode(raw) {
  const m = String(raw || "innerHTML").trim().toLowerCase();
  switch (m) {
    case "outer":
    case "outerhtml":
      return "outerHTML";
    case "beforeend":
    case "append":
      return "beforeend";
    case "afterbegin":
    case "prepend":
      return "afterbegin";
    case "morph":
      return "morph";
    case "inner":
    case "innerhtml":
    default:
      return "innerHTML";
  }
}

function syncElementAttributes(target, source) {
  for (const attr of Array.from(target.attributes)) {
    if (!source.hasAttribute(attr.name)) {
      target.removeAttribute(attr.name);
    }
  }
  for (const attr of Array.from(source.attributes)) {
    if (target.getAttribute(attr.name) !== attr.value) {
      target.setAttribute(attr.name, attr.value);
    }
  }
  // Preserve focused input value so typing isn't clobbered during live SSE morphs.
  if (target.tagName === "INPUT" || target.tagName === "TEXTAREA") {
    const active = target.getRootNode?.()?.activeElement === target;
    if (!active && "value" in source && target.value !== source.value) {
      target.value = source.value;
    }
  }
}

/**
 * Lightweight Datastar-style DOM morphing: diffs children in place by `id` / `data-pt-key` / index
 * so focus, scroll positions, and unchanged sibling nodes are preserved across live updates.
 */
export function morphChildren(target, nextContainer) {
  const nextNodes = Array.from(nextContainer.childNodes);
  const existingByKey = new Map();
  for (const child of Array.from(target.childNodes)) {
    if (child.nodeType === 1) {
      const k = child.getAttribute("data-pt-key") || child.id;
      if (k) existingByKey.set(k, child);
    }
  }

  for (let i = 0; i < nextNodes.length; i++) {
    const nextNode = nextNodes[i];
    const curNode = target.childNodes[i];

    if (nextNode.nodeType === 1) {
      const key = nextNode.getAttribute("data-pt-key") || nextNode.id;
      let matched = null;
      if (key) {
        matched = existingByKey.get(key) || null;
        if (matched) existingByKey.delete(key);
      } else if (curNode && curNode.nodeType === 1 && curNode.tagName === nextNode.tagName) {
        const curKey = curNode.getAttribute("data-pt-key") || curNode.id;
        if (!curKey) {
          matched = curNode;
        }
      }

      if (matched) {
        if (matched !== curNode) {
          target.insertBefore(matched, curNode || null);
        }
        syncElementAttributes(matched, nextNode);
        morphChildren(matched, nextNode);
      } else {
        target.insertBefore(nextNode.cloneNode(true), curNode || null);
      }
    } else if (nextNode.nodeType === 3) {
      if (curNode && curNode.nodeType === 3) {
        if (curNode.textContent !== nextNode.textContent) {
          curNode.textContent = nextNode.textContent;
        }
      } else {
        target.insertBefore(nextNode.cloneNode(true), curNode || null);
      }
    }
  }

  while (target.childNodes.length > nextNodes.length) {
    target.lastChild.remove();
  }
}

const SKELETON_STYLE_TEXT = `
.portico-slot-skeleton{display:flex;flex-direction:column;gap:10px;padding:12px 2px;}
.portico-skeleton-bar{height:12px;border-radius:6px;background:linear-gradient(90deg,var(--surface-2,rgba(148,163,184,.16)) 25%,var(--surface-3,rgba(148,163,184,.30)) 50%,var(--surface-2,rgba(148,163,184,.16)) 75%);background-size:200% 100%;animation:portico-shimmer 1.4s ease-in-out infinite;}
.portico-skeleton-title{height:16px;width:42%;}
.portico-skeleton-line{width:100%;}
.portico-skeleton-short{width:68%;}
@keyframes portico-shimmer{0%{background-position:200% 0;}100%{background-position:-200% 0;}}
@media (prefers-reduced-motion:reduce){.portico-skeleton-bar{animation:none;}}
`;

/**
 * Builds an accessible lightweight skeleton shimmer placeholder rendered while
 * a slot is fetching or awaiting viewport intersection (`lazy="viewport"`).
 */
export function buildSkeletonHtml() {
  return `<div class="portico-slot-skeleton" data-pt-skeleton="true" role="status" aria-busy="true" aria-label="Loading fragment"><div class="portico-skeleton-bar portico-skeleton-title"></div><div class="portico-skeleton-bar portico-skeleton-line"></div><div class="portico-skeleton-bar portico-skeleton-line portico-skeleton-short"></div></div>`;
}

function nowMs() {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function adoptPortalStyles(shadowRoot) {
  const sheet = globalThis.__porticoSheets?.get?.("portico-base");
  if (sheet && typeof CSSStyleSheet !== "undefined" && sheet instanceof CSSStyleSheet) {
    if ("adoptedStyleSheets" in shadowRoot) {
      shadowRoot.adoptedStyleSheets = [sheet];
      const skelEl = document.createElement("style");
      skelEl.setAttribute("data-pt-skeleton-style", "true");
      skelEl.textContent = SKELETON_STYLE_TEXT;
      shadowRoot.appendChild(skelEl);
      return;
    }
  }
  const styleEl = document.createElement("style");
  styleEl.textContent =
    (typeof sheet === "string"
      ? sheet
      : ":host{display:block;font-family:var(--font-sans,system-ui,sans-serif);color:var(--fg-1,#0f172a);}") +
    SKELETON_STYLE_TEXT;
  shadowRoot.appendChild(styleEl);
}

const BaseElement = typeof HTMLElement !== "undefined" ? HTMLElement : class {};

export class PorticoRenderSlotElement extends BaseElement {
  static get observedAttributes() {
    return ["src", "sse", "principal", "symbol", "channel", "display-mode", "timeout-ms"];
  }

  constructor() {
    super();
    this._root = null;
    this._bannerHost = null;
    this._fallbackHost = null;
    this._sseSource = null;
    this._abort = null;
    this._retryTimer = null;
    this._observer = null;
    this._lazyPending = false;
    this._connected = false;
    this._hydrated = false;
    this._ssePatchCount = 0;
    this._resilience = createSlotResilienceMachine({
      baseDelayMs: 2000,
      maxDelayMs: 30000,
      maxAutoRetries: 3,
    });
    this._onPrincipalChanged = null;
    this._onRevocationChanged = null;
    this._onSymbolSelected = null;
    this._onVisibilityChange = null;
    this._onPageHide = null;
  }

  get healthState() {
    return this._resilience.snapshot().state;
  }

  _timeoutMs() {
    const raw = Number(this.getAttribute("timeout-ms"));
    return Number.isFinite(raw) && raw >= 500 ? raw : 8000;
  }

  _clearRetryTimer() {
    if (this._retryTimer) {
      clearTimeout(this._retryTimer);
      this._retryTimer = null;
    }
  }

  _disconnectObserver() {
    if (this._observer) {
      try {
        this._observer.disconnect();
      } catch {
        /* ignore */
      }
      this._observer = null;
    }
  }

  _slotTitle() {
    const parentSlot = this.closest?.("portico-slot");
    return parentSlot?.getAttribute?.("title") || this.getAttribute("src") || "Render Slot";
  }

  _slotId() {
    const parentSlot = this.closest?.("portico-slot");
    return (
      this.getAttribute("slot-id") ||
      this.getAttribute("id") ||
      parentSlot?.getAttribute?.("slot-id") ||
      parentSlot?.getAttribute?.("id") ||
      parentSlot?.getAttribute?.("title") ||
      this.getAttribute("src") ||
      "render-slot"
    );
  }

  _reportMount(elapsedMs, src) {
    try {
      globalThis.__porticoTelemetry?.recordMount?.(this._slotId(), elapsedMs, {
        kind: "render-slot",
        src: src || this.getAttribute("src") || "",
      });
    } catch {
      // Telemetry reporting must never break slot rendering.
    }
  }

  _reportError(code, message, src) {
    try {
      globalThis.__porticoTelemetry?.recordError?.(this._slotId(), code, message, {
        kind: "render-slot",
        src: src || this.getAttribute("src") || "",
      });
    } catch {
      // Telemetry reporting must never break slot rendering.
    }
  }

  _setLoadingState(loading, { renderSkeleton = false } = {}) {
    if (loading) {
      this.setAttribute("data-slot-loading", "true");
      if (renderSkeleton && this._root && !this._resilience.snapshot().hasValidContent) {
        const hasSkeleton = Boolean(this._root.querySelector?.("[data-pt-skeleton]"));
        if (!hasSkeleton) {
          this._root.innerHTML = buildSkeletonHtml();
        }
      }
    } else {
      this.removeAttribute("data-slot-loading");
    }
  }

  _clearSkeletonIfPresent(targetEl) {
    if (
      targetEl === this._root &&
      targetEl?.firstElementChild?.hasAttribute?.("data-pt-skeleton")
    ) {
      targetEl.replaceChildren();
    }
  }

  _publishHealth(snap) {
    this.setAttribute("data-slot-health", snap.state);
    if (
      snap.state === SLOT_HEALTH.HEALTHY ||
      snap.state === SLOT_HEALTH.FAILED ||
      snap.state === SLOT_HEALTH.DEGRADED
    ) {
      this._setLoadingState(false);
    }
    this._clearRetryTimer();

    if (this._bannerHost && this._fallbackHost && this._root) {
      if (snap.state === SLOT_HEALTH.FAILED) {
        this._disconnectSse();
        this._bannerHost.replaceChildren();
        this._root.hidden = true;
        this._fallbackHost.hidden = false;
        this._fallbackHost.innerHTML = buildFailClosedCardHtml({
          title: this._slotTitle(),
          runtime: "render-slot",
          code: snap.lastError?.code || "ERR_SLOT_FAILED",
          message: snap.lastError?.message || "Fragment upstream failed to respond.",
          endpoint: snap.lastError?.source || this.getAttribute("src") || "",
          consecutiveFailures: snap.consecutiveFailures,
          circuitOpen: snap.circuitOpen,
          nextRetryMs: snap.nextRetryMs,
        });
      } else if (snap.state === SLOT_HEALTH.DEGRADED) {
        this._fallbackHost.replaceChildren();
        this._fallbackHost.hidden = true;
        this._root.hidden = false;
        this._bannerHost.innerHTML = buildDegradedBannerHtml({
          code: snap.lastError?.code || "ERR_SLOT_DEGRADED",
          message:
            snap.lastError?.message ||
            "Live updates temporarily interrupted — showing last known good view.",
          circuitOpen: snap.circuitOpen,
          nextRetryMs: snap.nextRetryMs,
        });
      } else {
        this._bannerHost.replaceChildren();
        this._fallbackHost.replaceChildren();
        this._fallbackHost.hidden = true;
        this._root.hidden = false;
      }
    }

    if (
      (snap.state === SLOT_HEALTH.FAILED || snap.state === SLOT_HEALTH.DEGRADED) &&
      !snap.circuitOpen &&
      snap.nextRetryMs &&
      this._connected
    ) {
      this._retryTimer = setTimeout(() => {
        this._retryTimer = null;
        if (!this._connected) return;
        if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
        this.recover({ manual: false });
      }, snap.nextRetryMs);
    }

    if (typeof CustomEvent !== "undefined") {
      try {
        this.dispatchEvent(
          new CustomEvent("portico.event.v1.slot_health", {
            bubbles: true,
            composed: true,
            detail: {
              runtime: "render-slot",
              src: this.getAttribute("src") || "",
              ...snap,
            },
          }),
        );
      } catch {
        // Never allow telemetry dispatch to affect sibling portlets
      }
    }
  }

  _context() {
    return {
      principal: this.getAttribute("principal") || "alice",
      symbol: this.getAttribute("symbol") || "ALL",
      channel: this.getAttribute("channel") || "default",
      displayMode: this.getAttribute("display-mode") || "compact",
    };
  }

  _parseSanitizedFragment(rawHtml) {
    const clean = sanitizeFragmentHtml(rawHtml);
    const tpl = document.createElement("template");
    tpl.innerHTML = clean;
    sanitizeDomTree(tpl.content);
    return tpl.content;
  }

  _resolveTarget(selector, triggerEl) {
    if (!selector || selector === "host" || selector === "root") return this._root;
    if (selector === "this") return triggerEl || this._root;
    if (selector.startsWith("closest ")) {
      const innerSel = selector.slice("closest ".length).trim();
      return triggerEl?.closest?.(innerSel) || this._root;
    }
    return this._root.querySelector(selector) || this._root;
  }

  _applySwap(targetEl, rawHtml, mode) {
    if (!targetEl) return;
    const frag = this._parseSanitizedFragment(rawHtml);
    const swapMode = normalizeSwapMode(mode);

    if (swapMode === "morph") {
      const box = document.createElement("div");
      box.appendChild(frag);
      morphChildren(targetEl, box);
      return;
    }
    if (swapMode === "outerHTML") {
      if (targetEl === this._root) {
        this._root.replaceChildren(frag);
      } else {
        targetEl.replaceWith(frag);
      }
      return;
    }
    if (swapMode === "beforeend") {
      targetEl.appendChild(frag);
      return;
    }
    if (swapMode === "afterbegin") {
      targetEl.insertBefore(frag, targetEl.firstChild);
      return;
    }
    targetEl.replaceChildren(frag);
  }

  async _executeRequest({ method, url, body, contentType, targetEl, swapMode, formEl }) {
    const startedAt = nowMs();
    const resolved = appendContextParams(url, this._context());
    if (!resolved) {
      const snap = this._resilience.recordCompleteFailure({
        code: "ERR_SLOT_INVALID_URL",
        message: "Blocked disallowed non-/mfe/ fragment URL.",
        source: String(url ?? ""),
      });
      this._publishHealth(snap);
      this._reportError(
        "ERR_SLOT_INVALID_URL",
        "Blocked disallowed non-/mfe/ fragment URL.",
        String(url ?? ""),
      );
      return;
    }
    if (this._abort) this._abort.abort();
    const ctrl = new AbortController();
    this._abort = ctrl;
    this.setAttribute("data-busy", "true");
    const isRootFetch = targetEl === this._root;
    if (isRootFetch) {
      this._setLoadingState(true, { renderSkeleton: !this._resilience.snapshot().hasValidContent });
    }
    let timedOut = false;
    const timeoutId = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
    }, this._timeoutMs());

    const isSubAction = targetEl !== this._root || method === "POST";

    try {
      const headers = {
        Accept: "text/html",
        "X-Portico-Slot-Request": "true",
      };
      if (contentType) headers["Content-Type"] = contentType;
      const res = await fetch(resolved, {
        method,
        headers,
        body,
        signal: ctrl.signal,
      });
      const html = await res.text();
      if (ctrl.signal.aborted) return;

      this.setAttribute("data-last-status", String(res.status));
      const classified = classifyHttpStatus(res.status);
      if (!classified.ok) {
        const errInfo = {
          code: classified.code,
          message: `Upstream returned HTTP ${res.status} for fragment request.`,
          source: resolved,
        };
        const snap = isSubAction
          ? this._resilience.recordPartialFailure(errInfo)
          : this._resilience.recordCompleteFailure(errInfo);
        this._publishHealth(snap);
        this._reportError(errInfo.code, errInfo.message, resolved);
        return;
      }

      // Always render 2xx and Cedar 401/403 restriction cards cleanly inside the isolated shadow root.
      this._clearSkeletonIfPresent(targetEl);
      this._applySwap(targetEl, html, swapMode);
      const healthySnap = this._resilience.markHealthy();
      this._publishHealth(healthySnap);
      this._reportMount(nowMs() - startedAt, resolved);
      if (!this._sseSource && this.getAttribute("sse")) {
        this._connectSse();
      }

      if (res.ok && formEl && typeof formEl.reset === "function") {
        formEl.reset();
      }
      if (res.ok && method === "POST") {
        this.dispatchEvent(
          new CustomEvent("portico.event.v1.audit_updated", {
            bubbles: true,
            composed: true,
            detail: { slice: "render-slot", url: resolved },
          }),
        );
      }
    } catch (err) {
      if (err?.name === "AbortError" && !timedOut) return;
      const errInfo = timedOut
        ? {
            code: "ERR_SLOT_TIMEOUT",
            message: `Fragment upstream timed out after ${Math.round(this._timeoutMs() / 1000)}s.`,
            source: resolved,
          }
        : {
            code: "ERR_SLOT_FETCH",
            message: String(err?.message ?? err ?? "Fragment upstream unreachable"),
            source: resolved,
          };
      const snap = isSubAction
        ? this._resilience.recordPartialFailure(errInfo)
        : this._resilience.recordCompleteFailure(errInfo);
      this._publishHealth(snap);
      this._reportError(errInfo.code, errInfo.message, resolved);
    } finally {
      clearTimeout(timeoutId);
      if (this._abort === ctrl) {
        this._abort = null;
        this.removeAttribute("data-busy");
        if (!this._lazyPending) {
          this._setLoadingState(false);
        }
      }
    }
  }

  _bindEvents() {
    this.shadowRoot.addEventListener("click", (ev) => {
      try {
        const path = typeof ev.composedPath === "function" ? ev.composedPath() : [ev.target];
        const recoverTrigger = path.find(
          (n) => n && n.nodeType === 1 && n.hasAttribute("data-pt-recover"),
        );
        if (recoverTrigger) {
          ev.preventDefault();
          const kind = recoverTrigger.getAttribute("data-pt-recover");
          this.recover({ manual: true, hard: kind === "reload" });
          return;
        }

        const trigger = path.find(
          (n) =>
            n &&
            n.nodeType === 1 &&
            (n.hasAttribute("data-pt-get") ||
              n.hasAttribute("data-pt-post") ||
              n.hasAttribute("data-pt-emit")),
        );
        if (!trigger) return;
        if (trigger.tagName === "FORM") return;

        if (trigger.hasAttribute("data-pt-emit")) {
          const eventName = trigger.getAttribute("data-pt-emit");
          const rawDetail = trigger.getAttribute("data-pt-detail") || "{}";
          let detail = {};
          try {
            detail = JSON.parse(rawDetail);
          } catch {
            detail = {};
          }
          if (detail && typeof detail === "object" && !("channel" in detail)) {
            detail.channel = this.getAttribute("channel") || "default";
          }
          this.dispatchEvent(
            new CustomEvent(eventName, { bubbles: true, composed: true, detail }),
          );
        }

        const getUrl = trigger.getAttribute("data-pt-get");
        const postUrl = trigger.getAttribute("data-pt-post");
        if (!getUrl && !postUrl) return;
        ev.preventDefault();
        const targetEl = this._resolveTarget(trigger.getAttribute("data-pt-target"), trigger);
        const swapMode = trigger.getAttribute("data-pt-swap") || "innerHTML";
        this._executeRequest({
          method: postUrl ? "POST" : "GET",
          url: postUrl || getUrl,
          targetEl,
          swapMode,
        });
      } catch (err) {
        const snap = this._resilience.recordPartialFailure({
          code: "ERR_SLOT_EVENT",
          message: String(err?.message ?? err),
          source: this.getAttribute("src") || "",
        });
        this._publishHealth(snap);
      }
    });

    this.shadowRoot.addEventListener("submit", (ev) => {
      const form = ev.target;
      if (!form || form.nodeType !== 1 || form.tagName !== "FORM") return;
      const postUrl = form.getAttribute("data-pt-post");
      const getUrl = form.getAttribute("data-pt-get");
      if (!postUrl && !getUrl) return;
      ev.preventDefault();

      const targetEl = this._resolveTarget(form.getAttribute("data-pt-target"), form);
      const swapMode = form.getAttribute("data-pt-swap") || "innerHTML";
      const formData = new FormData(form);
      const params = new URLSearchParams();
      for (const [k, v] of formData.entries()) {
        params.append(k, String(v));
      }

      if (postUrl) {
        this._executeRequest({
          method: "POST",
          url: postUrl,
          body: params.toString(),
          contentType: "application/x-www-form-urlencoded",
          targetEl,
          swapMode,
          formEl: form,
        });
      } else {
        const sep = getUrl.includes("?") ? "&" : "?";
        this._executeRequest({
          method: "GET",
          url: `${getUrl}${sep}${params.toString()}`,
          targetEl,
          swapMode,
          formEl: form,
        });
      }
    });
  }

  _disconnectSse() {
    if (this._sseSource) {
      try {
        this._sseSource.close();
      } catch {
        /* ignore */
      }
      this._sseSource = null;
    }
  }

  _connectSse() {
    this._disconnectSse();
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    const rawSse = this.getAttribute("sse");
    if (!rawSse || typeof EventSource === "undefined") return;
    const url = appendContextParams(rawSse, this._context());
    if (!url) return;

    try {
      const es = new EventSource(url);
      this._sseSource = es;
      const applyPatch = (ev) => {
        try {
          const patch = parseDatastarPatch(ev.data);
          if (!patch) return;
          if (
            this._resilience.snapshot().state === SLOT_HEALTH.FAILED &&
            patch.selector !== "host" &&
            patch.selector !== "root"
          ) {
            return;
          }
          const targetEl = this._resolveTarget(patch.selector, this._root);
          this._applySwap(targetEl, patch.html, patch.mode);
          this._ssePatchCount += 1;
          this.setAttribute("data-sse-patches", String(this._ssePatchCount));
          if (this._resilience.snapshot().state !== SLOT_HEALTH.HEALTHY) {
            this._publishHealth(this._resilience.markHealthy());
          }
        } catch (err) {
          const snap = this._resilience.recordPartialFailure({
            code: "ERR_SSE_PATCH",
            message: String(err?.message ?? err),
            source: url,
          });
          this._publishHealth(snap);
        }
      };
      es.onopen = () => {
        if (this._resilience.snapshot().state === SLOT_HEALTH.DEGRADED) {
          this._publishHealth(this._resilience.markHealthy());
        }
      };
      es.onerror = () => {
        if (this._sseSource !== es) return;
        this._disconnectSse();
        if (!this._connected) return;
        if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
        const snap = this._resilience.recordPartialFailure({
          code: "ERR_SSE_DISCONNECTED",
          message: "Live SSE stream interrupted — showing last known good view.",
          source: url,
        });
        this._publishHealth(snap);
      };
      es.addEventListener("portico-patch-elements", applyPatch);
      es.addEventListener("datastar-patch-elements", applyPatch);
      es.onmessage = applyPatch;
    } catch (err) {
      const snap = this._resilience.recordPartialFailure({
        code: "ERR_SSE_CONNECT",
        message: String(err?.message ?? err),
        source: url,
      });
      this._publishHealth(snap);
    }
  }

  refresh() {
    if (this._lazyPending) {
      this._disconnectObserver();
      this._lazyPending = false;
      this._hydrated = true;
      this.setAttribute("data-hydrated", "fetch");
    }
    const src = this.getAttribute("src");
    if (!src || !this._root) return;
    this._executeRequest({
      method: "GET",
      url: src,
      targetEl: this._root,
      swapMode: "morph",
    });
  }

  _stripFaultParam(rawUrl) {
    if (!rawUrl || !rawUrl.includes("fault=")) return rawUrl;
    try {
      const u = new URL(rawUrl, "http://portico.local");
      u.searchParams.delete("fault");
      return `${u.pathname}${u.search}`;
    } catch {
      return rawUrl;
    }
  }

  /**
   * Gracefully recovers a failed or degraded render-slot without reloading sibling portlets.
   */
  recover({ manual = true, hard = false, resetCircuit = manual } = {}) {
    this._clearRetryTimer();
    this._disconnectSse();
    const prev = this._resilience.snapshot();
    if (manual || hard) {
      this._suppressAttrRefresh = true;
      try {
        const rawSrc = this.getAttribute("src");
        if (rawSrc && rawSrc.includes("fault=")) {
          this.setAttribute("src", this._stripFaultParam(rawSrc));
        }
        const rawSse = this.getAttribute("sse");
        if (rawSse && rawSse.includes("fault=")) {
          this.setAttribute("sse", this._stripFaultParam(rawSse));
        }
      } finally {
        this._suppressAttrRefresh = false;
      }
    }
    const snap = this._resilience.beginRecovery({ manual, resetCircuit });
    this._publishHealth(snap);
    const src = this.getAttribute("src");
    if (src && this._root) {
      this._executeRequest({
        method: "GET",
        url: src,
        targetEl: this._root,
        swapMode: hard || prev.state === SLOT_HEALTH.FAILED ? "innerHTML" : "morph",
      });
    } else {
      this._connectSse();
    }
  }

  connectedCallback() {
    if (!this.shadowRoot) {
      this.attachShadow({ mode: "open" });
      adoptPortalStyles(this.shadowRoot);
      const bannerHost = document.createElement("div");
      bannerHost.className = "portico-render-banner-host";
      const fallbackHost = document.createElement("div");
      fallbackHost.className = "portico-render-fallback-host";
      fallbackHost.hidden = true;
      const root = document.createElement("div");
      root.className = "portico-render-root";
      root.setAttribute("data-render-root", "true");
      this.shadowRoot.append(bannerHost, fallbackHost, root);
      this._bannerHost = bannerHost;
      this._fallbackHost = fallbackHost;
      this._root = root;
      this._bindEvents();
    }

    this._connected = true;

    let deferSseToFetch = false;
    // Initial SSR hydration: consume `<template data-pt-ssr>` once (preserved across DOM reparenting!).
    if (!this._hydrated) {
      const ssrTpl = this.querySelector("template[data-pt-ssr]");
      if (ssrTpl) {
        const ssrStart = nowMs();
        const rawSsr = ssrTpl.innerHTML;
        ssrTpl.remove();
        this._applySwap(this._root, rawSsr, "innerHTML");
        this._hydrated = true;
        this.setAttribute("data-hydrated", "ssr");
        // Check if SSR itself rendered an upstream-unavailable restriction error card
        if (rawSsr.includes("ERR_UPSTREAM_UNAVAILABLE") || rawSsr.includes("ERR_UPSTREAM_HTTP")) {
          const snap = this._resilience.recordCompleteFailure({
            code: "ERR_SSR_UPSTREAM_UNAVAILABLE",
            message: "Slice upstream was unreachable during SSR.",
            source: this.getAttribute("src") || "",
          });
          this._publishHealth(snap);
          this._reportError(
            "ERR_SSR_UPSTREAM_UNAVAILABLE",
            "Slice upstream was unreachable during SSR.",
            this.getAttribute("src") || "",
          );
          deferSseToFetch = true;
        } else {
          this._publishHealth(this._resilience.markHealthy());
          this._reportMount(nowMs() - ssrStart, this.getAttribute("src") || "");
        }
      } else if (this.getAttribute("src")) {
        deferSseToFetch = true;
        if (this.getAttribute("lazy") === "viewport" && typeof IntersectionObserver === "function") {
          this._lazyPending = true;
          this.setAttribute("data-hydrated", "lazy");
          this._setLoadingState(true, { renderSkeleton: true });
          this._disconnectObserver();
          this._observer = new IntersectionObserver(
            (entries) => {
              const hit =
                Array.isArray(entries) &&
                entries.some((entry) => entry && (entry.isIntersecting || entry.intersectionRatio > 0));
              if (!hit) return;
              this._disconnectObserver();
              if (!this._connected) return;
              this._lazyPending = false;
              this._hydrated = true;
              this.setAttribute("data-hydrated", "fetch");
              this.refresh();
            },
            { rootMargin: "150px" },
          );
          this._observer.observe(this);
        } else {
          this._hydrated = true;
          this.setAttribute("data-hydrated", "fetch");
          this.refresh();
        }
      }
    }

    if (!deferSseToFetch && !this._lazyPending && this._resilience.snapshot().state !== SLOT_HEALTH.FAILED) {
      this._connectSse();
    }

    this._onPrincipalChanged = (ev) => {
      const next = ev.detail?.principal;
      if (next && next !== this.getAttribute("principal")) {
        this.setAttribute("principal", next);
      } else if (!this._lazyPending) {
        this.refresh();
        this._connectSse();
      }
    };
    this._onRevocationChanged = () => {
      if (this._lazyPending) return;
      this.refresh();
      this._connectSse();
    };
    this._onSymbolSelected = (ev) => {
      const myCh = this.getAttribute("channel") || "default";
      const evCh = ev.detail?.channel || "default";
      if (evCh !== myCh) return;
      const sym = ev.detail?.symbol;
      if (sym && sym !== this.getAttribute("symbol")) {
        this.setAttribute("symbol", sym);
      }
    };

    this._onVisibilityChange = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        this._disconnectSse();
      } else if (this._connected && !this._lazyPending) {
        const cur = this._resilience.snapshot().state;
        if (cur === SLOT_HEALTH.FAILED || cur === SLOT_HEALTH.DEGRADED) {
          this.recover({ manual: false, resetCircuit: true });
        } else {
          this._connectSse();
        }
      }
    };
    this._onOnline = () => {
      if (!this._connected || this._lazyPending) return;
      const cur = this._resilience.snapshot().state;
      if (cur === SLOT_HEALTH.FAILED || cur === SLOT_HEALTH.DEGRADED) {
        this.recover({ manual: false, resetCircuit: true });
      }
    };
    this._onPageHide = () => this._disconnectSse();

    window.addEventListener("portico.event.v1.principal_changed", this._onPrincipalChanged);
    window.addEventListener("portico.event.v1.revocation_changed", this._onRevocationChanged);
    window.addEventListener("portico.event.v1.symbol_selected", this._onSymbolSelected);
    window.addEventListener("online", this._onOnline);
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", this._onVisibilityChange);
    }
    window.addEventListener("pagehide", this._onPageHide);
    window.addEventListener("beforeunload", this._onPageHide);
  }

  attributeChangedCallback(name, oldVal, newVal) {
    if (!this._connected || this._suppressAttrRefresh || this._lazyPending || oldVal === newVal) return;
    if (name === "src" || name === "principal" || name === "symbol" || name === "display-mode") {
      this.refresh();
    }
    if (name === "sse" || name === "principal" || name === "symbol") {
      this._connectSse();
    }
  }

  disconnectedCallback() {
    this._connected = false;
    this._lazyPending = false;
    this._disconnectObserver();
    this._clearRetryTimer();
    this._disconnectSse();
    if (this._abort) {
      this._abort.abort();
      this._abort = null;
    }
    if (this._onPrincipalChanged) {
      window.removeEventListener("portico.event.v1.principal_changed", this._onPrincipalChanged);
    }
    if (this._onRevocationChanged) {
      window.removeEventListener("portico.event.v1.revocation_changed", this._onRevocationChanged);
    }
    if (this._onSymbolSelected) {
      window.removeEventListener("portico.event.v1.symbol_selected", this._onSymbolSelected);
    }
    if (this._onOnline) {
      window.removeEventListener("online", this._onOnline);
    }
    if (this._onVisibilityChange && typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", this._onVisibilityChange);
    }
    if (this._onPageHide) {
      window.removeEventListener("pagehide", this._onPageHide);
      window.removeEventListener("beforeunload", this._onPageHide);
    }
  }
}

export function definePorticoRenderSlot() {
  if (typeof customElements !== "undefined" && !customElements.get("portico-render-slot")) {
    customElements.define("portico-render-slot", PorticoRenderSlotElement);
  }
}

definePorticoRenderSlot();
