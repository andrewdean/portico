// Zero-dependency Page-Level Hypermedia & Datastar/HTMX Morph Driver (`@portico/hypermedia`).
// Pairs with Roc `Html` DSL SSR fragments (`roc-forge build --emit=rs`):
// - Declarative `data-pt-get` / `data-pt-post` / `data-pt-target` / `data-pt-swap="morph|innerHTML|outerHTML"`
// - Debounced input triggers (`data-pt-trigger="input delay:120ms, search"`) with `AbortController`
// - Focus-preserving Datastar-style keyed DOM morphing (`id` / `data-pt-key`) so search inputs never
//   lose cursor position while cards, counts, and active filter pills update smoothly in place.
// - Strict same-origin `/` path guard + CSP-safe HTML sanitization (zero `<script>` / `on*` execution).

const DANGEROUS_TAGS = new Set(["SCRIPT", "OBJECT", "EMBED", "BASE", "IFRAME"]);
const MAX_TRIGGER_DELAY_MS = 2000;

function isSafeFragmentUrl(raw) {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  return trimmed.startsWith("/") && !trimmed.startsWith("//");
}

function sanitizeFragmentRoot(root) {
  if (!root || typeof root.querySelectorAll !== "function") return;
  for (const el of Array.from(root.querySelectorAll("*"))) {
    if (DANGEROUS_TAGS.has(el.tagName)) {
      el.remove();
      continue;
    }
    for (const attr of Array.from(el.attributes || [])) {
      const name = attr.name.toLowerCase();
      const val = String(attr.value || "").trim().toLowerCase();
      if (name.startsWith("on") || ((name === "href" || name === "src" || name === "action") && val.startsWith("javascript:"))) {
        el.removeAttribute(attr.name);
      }
    }
  }
}

function nodeKey(node) {
  if (!node || node.nodeType !== 1) return "";
  return node.getAttribute("data-pt-key") || node.id || "";
}

function syncAttributes(cur, next, preserveFocusedValue) {
  const curAttrs = Array.from(cur.attributes || []);
  const nextNames = new Set(Array.from(next.attributes || []).map((a) => a.name));

  for (const attr of curAttrs) {
    if (!nextNames.has(attr.name)) {
      cur.removeAttribute(attr.name);
    }
  }
  for (const attr of Array.from(next.attributes || [])) {
    if (preserveFocusedValue && attr.name === "value") continue;
    if (cur.getAttribute(attr.name) !== attr.value) {
      cur.setAttribute(attr.name, attr.value);
    }
  }

  if (cur.tagName === "INPUT" || cur.tagName === "TEXTAREA") {
    if (!preserveFocusedValue) {
      const nextVal = next.getAttribute("value") ?? "";
      if (cur.value !== nextVal) {
        cur.value = nextVal;
      }
    }
  } else if (cur.tagName === "SELECT") {
    const selectedOpt = next.querySelector?.("option[selected]");
    const nextVal = selectedOpt ? selectedOpt.getAttribute("value") ?? selectedOpt.textContent ?? "" : "";
    if (nextVal && cur.value !== nextVal) {
      cur.value = nextVal;
    }
  }
}

/**
 * Focus-preserving Datastar-style keyed DOM morph between `cur` and `next`.
 */
export function morphNode(cur, next, activeEl = typeof document !== "undefined" ? document.activeElement : null) {
  if (!cur || !next) return;
  if (cur.nodeType !== next.nodeType || cur.nodeName !== next.nodeName) {
    cur.replaceWith(next.cloneNode(true));
    return;
  }
  if (cur.nodeType === 3) {
    if (cur.textContent !== next.textContent) {
      cur.textContent = next.textContent;
    }
    return;
  }
  if (cur.nodeType !== 1) return;

  const isFocusedInput = activeEl === cur && (cur.tagName === "INPUT" || cur.tagName === "TEXTAREA");
  syncAttributes(cur, next, isFocusedInput);

  // Morph children using key lookup (`data-pt-key` / `id`) + index fallback.
  const keyedExisting = new Map();
  for (const child of Array.from(cur.childNodes)) {
    const k = nodeKey(child);
    if (k) keyedExisting.set(k, child);
  }

  const nextChildren = Array.from(next.childNodes);
  let cursor = cur.firstChild;

  for (const nextChild of nextChildren) {
    const nk = nodeKey(nextChild);
    let match = nk ? keyedExisting.get(nk) || null : null;

    if (!match && cursor && !nodeKey(cursor) && cursor.nodeType === nextChild.nodeType && cursor.nodeName === nextChild.nodeName) {
      match = cursor;
    }

    if (match) {
      if (match !== cursor) {
        cur.insertBefore(match, cursor);
      } else {
        cursor = cursor.nextSibling;
      }
      morphNode(match, nextChild, activeEl);
    } else {
      cur.insertBefore(nextChild.cloneNode(true), cursor);
    }
  }

  while (cursor) {
    const toRemove = cursor;
    cursor = cursor.nextSibling;
    cur.removeChild(toRemove);
  }
}

/**
 * Swaps an HTML fragment string into `targetEl` using `morph` (default), `innerHTML`, or `outerHTML`.
 */
export function applyFragmentSwap(targetEl, html, swapMode = "morph") {
  if (!targetEl || typeof document === "undefined") return targetEl;
  const tpl = document.createElement("template");
  tpl.innerHTML = String(html || "").trim();
  sanitizeFragmentRoot(tpl.content);

  const firstEl = tpl.content.firstElementChild;
  if (swapMode === "innerHTML") {
    targetEl.replaceChildren(...Array.from(tpl.content.childNodes));
    return targetEl;
  }
  if (swapMode === "outerHTML" && firstEl) {
    targetEl.replaceWith(firstEl);
    return firstEl;
  }
  if (firstEl && targetEl.tagName === firstEl.tagName && (!targetEl.id || !firstEl.id || targetEl.id === firstEl.id)) {
    morphNode(targetEl, firstEl, document.activeElement);
    return targetEl;
  }
  targetEl.replaceChildren(...Array.from(tpl.content.childNodes));
  return targetEl;
}

/**
 * Parses `data-pt-trigger` delay in milliseconds (e.g. `"input delay:120ms, search"` -> `120`).
 */
export function parseTriggerDelayMs(triggerSpec) {
  if (typeof triggerSpec !== "string") return 0;
  const m = triggerSpec.match(/delay:(\d+)ms/i);
  return m ? Math.max(0, Math.min(MAX_TRIGGER_DELAY_MS, Number.parseInt(m[1], 10) || 0)) : 0;
}

/**
 * Merges a query parameter into a relative fragment URL cleanly.
 */
export function buildInputFragmentUrl(baseUrl, paramName, value) {
  const origin = "http://portico.local";
  const url = new URL(baseUrl, origin);
  if (paramName) {
    url.searchParams.set(paramName, String(value ?? ""));
  }
  return `${url.pathname}${url.search}`;
}

/**
 * Parses a Datastar `datastar-patch-elements` SSE `data` payload into `{ selector, mode, elements }`.
 * Format:
 *   selector #target-id
 *   mode morph
 *   elements <tbody id="target-id">...
 */
export function parseDatastarPatchElements(rawData) {
  let selector = "";
  let mode = "morph";
  const elementLines = [];
  for (const line of String(rawData || "").split(/\r?\n/)) {
    if (line.startsWith("selector ")) {
      selector = line.slice("selector ".length).trim();
    } else if (line.startsWith("mode ")) {
      const m = line.slice("mode ".length).trim();
      if (m) mode = m;
    } else if (line.startsWith("elements ")) {
      elementLines.push(line.slice("elements ".length));
    } else if (line === "elements") {
      elementLines.push("");
    }
  }
  return {
    selector,
    mode,
    elements: elementLines.join("\n"),
  };
}

/**
 * Applies a Datastar `datastar-patch-elements` SSE payload onto the live DOM using keyed morphing.
 * Returns `true` when the target element exists on the current page and was patched.
 */
export function applyDatastarPatch(rawData, root = typeof document !== "undefined" ? document : null) {
  if (!root || typeof root.querySelector !== "function") return false;
  const patch = typeof rawData === "string" ? parseDatastarPatchElements(rawData) : rawData;
  if (!patch || typeof patch.selector !== "string" || !patch.selector.trim()) return false;
  if (typeof patch.elements !== "string" || !patch.elements.trim()) return false;

  let targetEl = null;
  try {
    targetEl = root.querySelector(patch.selector);
  } catch {
    return false;
  }
  if (!targetEl) return false;

  const swapMode = patch.mode || "morph";
  const updated = applyFragmentSwap(targetEl, patch.elements, swapMode);
  if (updated && typeof updated.dispatchEvent === "function") {
    updated.dispatchEvent(
      new CustomEvent("portico:morphed", {
        bubbles: true,
        detail: {
          target: updated,
          source: "datastar-sse",
          selector: patch.selector,
          swap: swapMode,
        },
      }),
    );
  }
  return true;
}

function buildRequestHeaders() {
  const headers = {
    Accept: "text/html, application/xhtml+xml",
    "X-Portico-Request": "true",
  };
  try {
    if (typeof sessionStorage !== "undefined" && sessionStorage.getItem("portico_jwt_mode") === "1") {
      const token = sessionStorage.getItem("portico_jwt_token") || "";
      if (token) headers.Authorization = `Bearer ${token}`;
    }
  } catch {
    // ignore storage errors
  }
  return headers;
}

function syncBrowserUrlParam(paramName, value) {
  if (!paramName || typeof window === "undefined" || !window.history?.replaceState) return;
  try {
    const url = new URL(window.location.href);
    const trimmed = String(value ?? "").trim();
    if (trimmed) url.searchParams.set(paramName, trimmed);
    else url.searchParams.delete(paramName);
    if (url.toString() !== window.location.href) {
      window.history.replaceState(null, "", url.toString());
    }
  } catch {
    // ignore URL errors
  }
}

/**
 * Activates page-level declarative `data-pt-get` / `data-pt-post` / `data-pt-swap="morph"`
 * interactions outside Shadow DOM `<portico-render-slot>` containers.
 */
export function initPorticoHypermedia(root = typeof document !== "undefined" ? document : null) {
  if (!root || root.__porticoHypermediaBound) return;
  root.__porticoHypermediaBound = true;

  const inflightByTarget = new Map();
  const timersByEl = new WeakMap();

  async function executeRequest(triggerEl, method, rawUrl, pushParam, pushValue) {
    if (!isSafeFragmentUrl(rawUrl)) return;
    const targetSel = triggerEl.getAttribute("data-pt-target") || "";
    const targetEl = targetSel ? document.querySelector(targetSel) : triggerEl;
    if (!targetEl) return;
    const swapMode = triggerEl.getAttribute("data-pt-swap") || "morph";

    const key = targetSel || "__self";
    const prev = inflightByTarget.get(key);
    if (prev) prev.abort();
    const controller = new AbortController();
    inflightByTarget.set(key, controller);

    targetEl.setAttribute("aria-busy", "true");
    try {
      const res = await fetch(rawUrl, {
        method,
        headers: buildRequestHeaders(),
        signal: controller.signal,
      });
      if (!res.ok) return;
      const html = await res.text();
      if (controller.signal.aborted) return;

      const resolvedSwap = res.headers.get("X-Portico-Swap") || swapMode;
      const updated = applyFragmentSwap(targetEl, html, resolvedSwap);
      if (pushParam) {
        if (pushParam.startsWith("/") && !pushParam.startsWith("//") && typeof window !== "undefined" && window.history?.replaceState) {
          window.history.replaceState(null, "", pushParam);
        } else {
          syncBrowserUrlParam(pushParam, pushValue);
        }
      }
      if (updated && typeof updated.dispatchEvent === "function") {
        updated.dispatchEvent(
          new CustomEvent("portico:morphed", {
            bubbles: true,
            detail: { target: updated, url: rawUrl, swap: resolvedSwap },
          }),
        );
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
    } finally {
      if (inflightByTarget.get(key) === controller) {
        inflightByTarget.delete(key);
        targetEl.removeAttribute("aria-busy");
      }
    }
  }

  async function fetchAndMorph(rawUrl, targetSel, swapMode = "morph", method = "GET") {
    if (!isSafeFragmentUrl(rawUrl)) return false;
    const targetEl = targetSel ? document.querySelector(targetSel) : null;
    if (!targetEl) return false;
    await executeRequest(
      {
        getAttribute: (name) => {
          if (name === "data-pt-target") return targetSel;
          if (name === "data-pt-swap") return swapMode;
          return null;
        },
      },
      method,
      rawUrl,
      "",
      "",
    );
    return true;
  }

  if (typeof window !== "undefined") {
    window.porticoHypermedia = {
      morphUrl: fetchAndMorph,
      morphNode,
      applyFragmentSwap,
      parseDatastarPatchElements,
      applyDatastarPatch,
    };
  }

  root.addEventListener("click", (event) => {
    const target = event.target;
    if (!target || typeof target.closest !== "function") return;
    // Let `<portico-render-slot>` handle its own Shadow DOM triggers.
    if (target.closest("portico-render-slot")) return;
    const el = target.closest("[data-pt-get], [data-pt-post]");
    if (!el) return;
    if (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT") return;
    if (el.disabled) return;

    const getUrl = el.getAttribute("data-pt-get");
    const postUrl = el.getAttribute("data-pt-post");
    if (!getUrl && !postUrl) return;
    event.preventDefault();

    const url = postUrl || getUrl;
    const method = postUrl ? "POST" : "GET";
    const isReset =
      el.hasAttribute("data-mp-reset-filters") ||
      el.hasAttribute("data-catalog-reset-filters") ||
      el.hasAttribute("data-pt-reset-q");
    const explicitPush = el.getAttribute("data-pt-push-url") || "";
    executeRequest(el, method, url, explicitPush || (isReset ? "q" : ""), "");
  });

  const executeFormGet = (form) => {
    const baseUrl = form.getAttribute("data-pt-get");
    if (!baseUrl) return;
    const origin = "http://portico.local";
    const fragUrl = new URL(baseUrl, origin);
    const actionUrl = new URL(form.getAttribute("action") || window.location.pathname, origin);
    const fd = new FormData(form);
    for (const [k, v] of fd.entries()) {
      const s = String(v ?? "").trim();
      if (s) {
        fragUrl.searchParams.set(k, s);
        actionUrl.searchParams.set(k, s);
      } else {
        fragUrl.searchParams.delete(k);
        actionUrl.searchParams.delete(k);
      }
    }
    const pushHref = `${actionUrl.pathname}${actionUrl.search}`;
    executeRequest(form, "GET", `${fragUrl.pathname}${fragUrl.search}`, pushHref, "");
  };

  root.addEventListener("submit", (event) => {
    const form = event.target?.closest?.("form[data-pt-get]");
    if (!form) return;
    event.preventDefault();
    executeFormGet(form);
  });

  const handleInputTrigger = (el, immediate = false) => {
    const baseUrl = el.getAttribute("data-pt-get");
    if (!baseUrl) return;
    const paramName = el.getAttribute("name") || "q";
    const pushParam = el.getAttribute("data-pt-push-url") || "";
    const url = buildInputFragmentUrl(baseUrl, paramName, el.value);
    const delayMs = immediate ? 0 : parseTriggerDelayMs(el.getAttribute("data-pt-trigger") || "");

    const prevTimer = timersByEl.get(el);
    if (prevTimer) window.clearTimeout(prevTimer);

    if (delayMs > 0) {
      const timer = window.setTimeout(() => {
        timersByEl.delete(el);
        executeRequest(el, "GET", url, pushParam, el.value);
      }, delayMs);
      timersByEl.set(el, timer);
    } else {
      executeRequest(el, "GET", url, pushParam, el.value);
    }
  };

  root.addEventListener("input", (event) => {
    const el = event.target;
    if (!el || typeof el.getAttribute !== "function") return;
    if (!el.hasAttribute("data-pt-get") || !el.hasAttribute("data-pt-trigger")) return;
    handleInputTrigger(el, false);
  });

  root.addEventListener("search", (event) => {
    const el = event.target;
    if (!el || typeof el.getAttribute !== "function") return;
    if (!el.hasAttribute("data-pt-get") || !el.hasAttribute("data-pt-trigger")) return;
    handleInputTrigger(el, true);
  });

  root.addEventListener("change", (event) => {
    const el = event.target;
    if (!el || typeof el.getAttribute !== "function") return;
    if (el.tagName !== "SELECT") return;
    if (el.hasAttribute("data-pt-get")) {
      handleInputTrigger(el, true);
      return;
    }
    const parentForm = el.closest?.("form[data-pt-get]");
    if (parentForm) {
      executeFormGet(parentForm);
    }
  });

  root.addEventListener("keydown", (event) => {
    const el = event.target;
    if (
      event.key === "Escape" &&
      el &&
      el.tagName === "INPUT" &&
      el.hasAttribute("data-pt-get") &&
      el.hasAttribute("data-pt-trigger") &&
      el.value
    ) {
      event.preventDefault();
      el.value = "";
      handleInputTrigger(el, true);
    }
  });
}
