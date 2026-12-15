import test from "node:test";
import assert from "node:assert/strict";

import {
  validateMfeUrl,
  appendContextParams,
  isSafeAttrUrl,
  sanitizeFragmentHtml,
  parseDatastarPatch,
  normalizeSwapMode,
  morphChildren,
  buildSkeletonHtml,
  PorticoRenderSlotElement,
} from "./portico-render-slot.js";

test("validateMfeUrl enforces strict same-origin /mfe/ paths and blocks traversal/SSRF", () => {
  assert.equal(validateMfeUrl("/mfe/desk_brief/fragment"), "/mfe/desk_brief/fragment");
  assert.equal(
    validateMfeUrl("/mfe/desk_brief/alerts?severity=CRITICAL"),
    "/mfe/desk_brief/alerts?severity=CRITICAL",
  );
  assert.equal(validateMfeUrl("https://evil.example/mfe/desk_brief"), null);
  assert.equal(validateMfeUrl("//evil.example/mfe/desk_brief"), null);
  assert.equal(validateMfeUrl("/mfe/desk_brief/../../etc/passwd"), null);
  assert.equal(validateMfeUrl("/api/audit"), null);
  assert.equal(validateMfeUrl("javascript:alert(1)"), null);
});

test("appendContextParams injects principal/symbol/channel without clobbering existing query params", () => {
  const url = appendContextParams("/mfe/desk_brief/alerts?severity=CRITICAL&symbol=NVDA", {
    principal: "bob",
    symbol: "ALL",
    channel: "desk-a",
    displayMode: "maximized",
  });
  assert.ok(url.startsWith("/mfe/desk_brief/alerts?"));
  assert.ok(url.includes("severity=CRITICAL"));
  assert.ok(url.includes("symbol=NVDA"));
  assert.ok(url.includes("principal=bob"));
  assert.ok(url.includes("channel=desk-a"));
  assert.ok(url.includes("display_mode=maximized"));
});

test("sanitizeFragmentHtml strips scripts, iframes, inline handlers, and javascript: URIs while keeping data-pt-*", () => {
  const dirty =
    '<div class="w-card" onclick="alert(1)" data-pt-get="/mfe/desk_brief/alerts" data-pt-swap="morph">' +
    '<script>evil()</script><iframe src="https://evil.test"></iframe>' +
    '<a href="javascript:steal()" onmouseover="bad()">Link</a>' +
    '<button data-pt-post="/mfe/desk_brief/alerts/1/ack">Ack</button></div>';
  const clean = sanitizeFragmentHtml(dirty);
  assert.ok(!clean.includes("<script"));
  assert.ok(!clean.includes("evil()"));
  assert.ok(!clean.includes("<iframe"));
  assert.ok(!clean.includes("onclick"));
  assert.ok(!clean.includes("onmouseover"));
  assert.ok(!clean.includes("javascript:"));
  assert.ok(clean.includes('data-pt-get="/mfe/desk_brief/alerts"'));
  assert.ok(clean.includes('data-pt-swap="morph"'));
  assert.ok(clean.includes('data-pt-post="/mfe/desk_brief/alerts/1/ack"'));
  assert.equal(isSafeAttrUrl("javascript:alert(1)"), false);
  assert.equal(isSafeAttrUrl("data:text/html,<script>1</script>"), false);
  assert.equal(isSafeAttrUrl("/mfe/desk_brief/fragment"), true);
});

test("parseDatastarPatch supports both JSON and Datastar multi-line patch-elements protocols", () => {
  const jsonPatch = parseDatastarPatch(
    JSON.stringify({ selector: "#desk-live-ticker", mode: "morph", html: "<span>ok</span>" }),
  );
  assert.deepEqual(jsonPatch, {
    selector: "#desk-live-ticker",
    mode: "morph",
    html: "<span>ok</span>",
  });

  const linePatch = parseDatastarPatch(
    "selector #desk-notes-list\nmode prepend\nelements <div class=\"w-card\">Note 1</div>\nelements <div class=\"w-card\">Note 2</div>",
  );
  assert.deepEqual(linePatch, {
    selector: "#desk-notes-list",
    mode: "afterbegin",
    html: '<div class="w-card">Note 1</div>\n<div class="w-card">Note 2</div>',
  });

  assert.equal(normalizeSwapMode("outer"), "outerHTML");
  assert.equal(normalizeSwapMode("append"), "beforeend");
  assert.equal(normalizeSwapMode("prepend"), "afterbegin");
  assert.equal(normalizeSwapMode("morph"), "morph");
  assert.equal(normalizeSwapMode("inner"), "innerHTML");
});

test("morphChildren inserts new keyed siblings before an existing keyed node without dropping items", () => {
  function makeEl(tag, attrs = {}, children = []) {
    const attrMap = new Map(Object.entries(attrs));
    const node = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      childNodes: [],
      parentNode: null,
      get id() {
        return attrMap.get("id") || "";
      },
      get attributes() {
        return Array.from(attrMap.entries()).map(([name, value]) => ({ name, value }));
      },
      get lastChild() {
        return this.childNodes[this.childNodes.length - 1] || null;
      },
      getAttribute(k) {
        return attrMap.has(k) ? attrMap.get(k) : null;
      },
      hasAttribute(k) {
        return attrMap.has(k);
      },
      setAttribute(k, v) {
        attrMap.set(k, String(v));
      },
      removeAttribute(k) {
        attrMap.delete(k);
      },
      remove() {
        if (!this.parentNode) return;
        const idx = this.parentNode.childNodes.indexOf(this);
        if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
        this.parentNode = null;
      },
      insertBefore(child, refNode) {
        if (child.parentNode) child.remove();
        child.parentNode = this;
        if (!refNode) {
          this.childNodes.push(child);
        } else {
          const idx = this.childNodes.indexOf(refNode);
          if (idx >= 0) this.childNodes.splice(idx, 0, child);
          else this.childNodes.push(child);
        }
        return child;
      },
      cloneNode(deep) {
        const clonedAttrs = Object.fromEntries(attrMap.entries());
        const clonedKids = deep ? this.childNodes.map((c) => c.cloneNode(true)) : [];
        return makeEl(tag, clonedAttrs, clonedKids);
      },
    };
    for (const c of children) node.insertBefore(c, null);
    return node;
  }

  const existing403 = makeEl("div", { id: "order-ALG-403", "data-status": "PAUSED" });
  const target = makeEl("div", { id: "exec-orders-list" }, [existing403]);
  const nextContainer = makeEl("div", { id: "exec-orders-list" }, [
    makeEl("div", { id: "order-ALG-401", "data-status": "WORKING" }),
    makeEl("div", { id: "order-ALG-402", "data-status": "WORKING" }),
    makeEl("div", { id: "order-ALG-403", "data-status": "PAUSED" }),
    makeEl("div", { id: "order-ALG-404", "data-status": "FILLED" }),
  ]);

  morphChildren(target, nextContainer);

  assert.deepEqual(
    target.childNodes.map((n) => n.id),
    ["order-ALG-401", "order-ALG-402", "order-ALG-403", "order-ALG-404"],
  );
  // Existing keyed DOM node for ALG-403 must be preserved in-place, not recreated!
  assert.equal(target.childNodes[2], existing403);
});

test("buildSkeletonHtml emits accessible portico-slot-skeleton placeholder with aria-busy=true", () => {
  const html = buildSkeletonHtml();
  assert.ok(html.includes('class="portico-slot-skeleton"'));
  assert.ok(html.includes('aria-busy="true"'));
  assert.ok(html.includes('role="status"'));
});

function createMockSlotEnv() {
  const createNode = (tagName = "div") => {
    const attrs = new Map();
    const listeners = new Map();
    const node = {
      nodeType: 1,
      tagName: tagName.toUpperCase(),
      className: "",
      hidden: false,
      textContent: "",
      childNodes: [],
      _innerHTML: "",
      get innerHTML() {
        return this._innerHTML;
      },
      set innerHTML(val) {
        this._innerHTML = String(val ?? "");
        if (this._innerHTML.includes("data-pt-skeleton")) {
          const skel = createNode("div");
          skel.setAttribute("class", "portico-slot-skeleton");
          skel.setAttribute("data-pt-skeleton", "true");
          skel.setAttribute("aria-busy", "true");
          this.childNodes = [skel];
        } else {
          this.childNodes = [];
        }
      },
      get firstElementChild() {
        return this.childNodes.find((n) => n.nodeType === 1) || null;
      },
      get lastChild() {
        return this.childNodes[this.childNodes.length - 1] || null;
      },
      get attributes() {
        return Array.from(attrs.entries()).map(([name, value]) => ({ name, value }));
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      hasAttribute(k) {
        return attrs.has(k);
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      removeAttribute(k) {
        attrs.delete(k);
      },
      append(...nodes) {
        this.childNodes.push(...nodes);
      },
      appendChild(child) {
        this.childNodes.push(child);
        return child;
      },
      insertBefore(child, refNode) {
        if (!refNode) this.childNodes.push(child);
        else {
          const idx = this.childNodes.indexOf(refNode);
          if (idx >= 0) this.childNodes.splice(idx, 0, child);
          else this.childNodes.push(child);
        }
        return child;
      },
      replaceChildren(...nodes) {
        this.childNodes = [];
        this._innerHTML = "";
        for (const n of nodes) {
          if (n && Array.isArray(n.childNodes) && n.nodeType === 11) {
            this.childNodes.push(...n.childNodes);
          } else if (n) {
            this.childNodes.push(n);
          }
        }
      },
      querySelector(sel) {
        if (sel === "[data-pt-skeleton]") {
          return this.childNodes.find((n) => n.hasAttribute?.("data-pt-skeleton")) || null;
        }
        return null;
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type).add(fn);
      },
      removeEventListener(type, fn) {
        listeners.get(type)?.delete(fn);
      },
      dispatchEvent() {
        return true;
      },
      cloneNode() {
        return createNode(tagName);
      },
      remove() {},
    };
    if (tagName.toLowerCase() === "template") {
      node.content = {
        nodeType: 11,
        childNodes: [],
      };
      Object.defineProperty(node, "innerHTML", {
        get() {
          return node._innerHTML;
        },
        set(val) {
          node._innerHTML = String(val ?? "");
          const child = createNode("section");
          child.textContent = node._innerHTML;
          node.content.childNodes = [child];
        },
      });
    }
    return node;
  };

  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevFetch = globalThis.fetch;
  const prevIO = globalThis.IntersectionObserver;
  const prevTelemetry = globalThis.__porticoTelemetry;

  const winListeners = new Map();
  globalThis.window = {
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      winListeners.get(type)?.delete(fn);
    },
  };
  globalThis.document = {
    visibilityState: "visible",
    createElement: (tag) => createNode(tag),
    addEventListener() {},
    removeEventListener() {},
  };

  function makeSlot(initialAttrs = {}) {
    const hostAttrs = new Map(Object.entries(initialAttrs));
    const slot = new PorticoRenderSlotElement();
    slot.shadowRoot = null;
    slot.attachShadow = () => {
      slot.shadowRoot = createNode("shadow-root");
      return slot.shadowRoot;
    };
    slot.getAttribute = (k) => (hostAttrs.has(k) ? hostAttrs.get(k) : null);
    slot.hasAttribute = (k) => hostAttrs.has(k);
    slot.setAttribute = (k, v) => hostAttrs.set(k, String(v));
    slot.removeAttribute = (k) => hostAttrs.delete(k);
    slot.querySelector = () => null;
    slot.closest = () => null;
    slot.dispatchEvent = () => true;
    return slot;
  }

  function restore() {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevDocument === undefined) delete globalThis.document;
    else globalThis.document = prevDocument;
    if (prevFetch === undefined) delete globalThis.fetch;
    else globalThis.fetch = prevFetch;
    if (prevIO === undefined) delete globalThis.IntersectionObserver;
    else globalThis.IntersectionObserver = prevIO;
    if (prevTelemetry === undefined) delete globalThis.__porticoTelemetry;
    else globalThis.__porticoTelemetry = prevTelemetry;
  }

  return { makeSlot, restore };
}

test("lazy='viewport' defers fetch via IntersectionObserver (rootMargin 150px), shows skeleton, and reports mount telemetry", async () => {
  const env = createMockSlotEnv();
  const observerInstances = [];
  const fetched = [];
  const mountReports = [];

  globalThis.IntersectionObserver = class MockIntersectionObserver {
    constructor(cb, opts) {
      this.cb = cb;
      this.opts = opts;
      this.observed = [];
      this.disconnected = false;
      observerInstances.push(this);
    }
    observe(el) {
      this.observed.push(el);
    }
    disconnect() {
      this.disconnected = true;
    }
  };
  globalThis.fetch = async (url) => {
    fetched.push(url);
    return { status: 200, ok: true, text: async () => "<p>Loaded fragment</p>" };
  };
  globalThis.__porticoTelemetry = {
    recordMount(slotId, elapsedMs, meta) {
      mountReports.push({ slotId, elapsedMs, meta });
    },
    recordError() {},
  };

  try {
    const slot = env.makeSlot({
      id: "desk-brief-slot",
      src: "/mfe/desk_brief/fragment",
      lazy: "viewport",
    });
    slot.connectedCallback();

    // Deferred until intersection: no fetch yet, loading skeleton visible
    assert.equal(fetched.length, 0);
    assert.equal(observerInstances.length, 1);
    assert.deepEqual(observerInstances[0].opts, { rootMargin: "150px" });
    assert.equal(observerInstances[0].observed[0], slot);
    assert.equal(slot.getAttribute("data-slot-loading"), "true");
    assert.ok(slot._root.innerHTML.includes("portico-slot-skeleton"));
    assert.ok(slot._root.innerHTML.includes('aria-busy="true"'));

    // Non-intersecting callback should not trigger fetch
    observerInstances[0].cb([{ isIntersecting: false, intersectionRatio: 0 }]);
    assert.equal(fetched.length, 0);
    assert.equal(observerInstances[0].disconnected, false);

    // Intersecting callback disconnects observer and fetches
    observerInstances[0].cb([{ isIntersecting: true, intersectionRatio: 0.2 }]);
    assert.equal(observerInstances[0].disconnected, true);

    await new Promise((r) => setTimeout(r, 10));

    assert.equal(fetched.length, 1);
    assert.ok(fetched[0].startsWith("/mfe/desk_brief/fragment?"));
    assert.equal(slot.getAttribute("data-slot-loading"), null);
    assert.equal(slot.healthState, "healthy");
    assert.equal(mountReports.length, 1);
    assert.equal(mountReports[0].slotId, "desk-brief-slot");
    assert.equal(mountReports[0].meta.kind, "render-slot");
    assert.ok(mountReports[0].elapsedMs >= 0);

    slot.disconnectedCallback();
  } finally {
    env.restore();
  }
});

test("disconnectedCallback cleans up pending IntersectionObserver and failed fetch reports recordError telemetry", async () => {
  const env = createMockSlotEnv();
  const observerInstances = [];
  const errorReports = [];

  globalThis.IntersectionObserver = class MockIntersectionObserver {
    constructor(cb, opts) {
      this.cb = cb;
      this.opts = opts;
      this.disconnected = false;
      observerInstances.push(this);
    }
    observe() {}
    disconnect() {
      this.disconnected = true;
    }
  };
  globalThis.fetch = async () => ({
    status: 503,
    ok: false,
    text: async () => "Service Unavailable",
  });
  globalThis.__porticoTelemetry = {
    recordMount() {},
    recordError(slotId, code, message, meta) {
      errorReports.push({ slotId, code, message, meta });
    },
  };

  try {
    // 1. Lazy slot disconnected before intersecting cleans up observer
    const lazySlot = env.makeSlot({
      id: "unseen-slot",
      src: "/mfe/unseen/fragment",
      lazy: "viewport",
    });
    lazySlot.connectedCallback();
    assert.equal(observerInstances.length, 1);
    assert.equal(observerInstances[0].disconnected, false);
    lazySlot.disconnectedCallback();
    assert.equal(observerInstances[0].disconnected, true);

    // 2. Eager slot (no lazy attr) fetches immediately, clears loading state on 503, and reports error telemetry
    const eagerSlot = env.makeSlot({
      id: "failing-slot",
      src: "/mfe/risk/fragment",
    });
    eagerSlot.connectedCallback();
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(eagerSlot.getAttribute("data-slot-loading"), null);
    assert.equal(eagerSlot.healthState, "failed");
    assert.equal(errorReports.length, 1);
    assert.equal(errorReports[0].slotId, "failing-slot");
    assert.equal(errorReports[0].code, "ERR_SLOT_HTTP_503");
    assert.equal(errorReports[0].meta.kind, "render-slot");

    eagerSlot.disconnectedCallback();
  } finally {
    env.restore();
  }
});
