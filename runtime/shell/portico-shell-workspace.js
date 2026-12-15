import {
  SLOT_HEALTH,
  createSlotResilienceMachine,
  buildFailClosedCardHtml,
  buildDegradedBannerHtml,
} from "@portico/slot-resilience";
import { bus } from "@portico/bus-replay";
import {
  SLOT_SKELETON_HTML,
  escapeHtml,
  getActivePrincipal,
  getActiveZoomSlot,
  promptTextModal,
  setMaximized,
  showToast,
  syncUrlParamsDebounced,
} from "./portico-shell-core.js";

const PORTLET_LINK_CHANNELS = [
  { value: "default", label: "Link: Default" },
  { value: "group-a", label: "Link: Group A" },
  { value: "group-b", label: "Link: Group B" },
];

function normalizeTileChannel(raw, usesChannel = true) {
  if (!usesChannel) return "";
  const trimmed = String(raw || "").trim();
  if (!trimmed || trimmed === "default") return "default";
  if (trimmed === "desk-a" || trimmed === "group-a") return "group-a";
  if (trimmed === "desk-b" || trimmed === "group-b") return "group-b";
  return trimmed;
}

/**
 * Enhance a `<portico-slot>` or `<portico-iframe-slot>` element with chrome, maximize/zoom,
 * optional link-group channel selector (for bus-linked portlets only), fail-closed
 * resilience state machine, watchdog, and fault injection hooks.
 */
export function enhanceSlot(slot, opts = {}) {
  if (slot.dataset.porticoEnhanced === "true") return;
  slot.dataset.porticoEnhanced = "true";
  slot.dataset.slotHealth = SLOT_HEALTH.HEALTHY;

  const config = opts.config || {};
  const isIframe = slot.tagName.toLowerCase() === "portico-iframe-slot";
  const title = slot.getAttribute("title") || slot.getAttribute("widget-id") || "Widget";
  const runtime = slot.getAttribute("runtime") || (isIframe ? "iframe" : "roc-wc");
  const zoomable = slot.getAttribute("zoomable") === "true";
  const composable = opts.composable || slot.getAttribute("composable") === "true";
  const locked = Boolean(opts.locked || slot.getAttribute("locked") === "true");
  const channel = slot.getAttribute("channel") || "";

  const header = document.createElement("div");
  header.className = "portico-slot-header";

  const titleWrap = document.createElement("div");
  titleWrap.className = "portico-slot-title-wrap";
  const h = document.createElement("h3");
  h.className = "portico-slot-title";
  h.textContent = title;
  const pill = document.createElement("span");
  pill.className = `${
    isIframe
      ? "pill pill-warning"
      : runtime === "render-slot"
        ? "pill pill-accent"
        : "pill pill-primary"
  } portico-ui-debug`;
  pill.textContent = runtime;

  const healthPill = document.createElement("span");
  healthPill.className = "pill mono";
  healthPill.dataset.slotHealthPill = "true";
  healthPill.hidden = true;

  titleWrap.append(h, pill);
  if (locked) {
    const lockPill = document.createElement("span");
    lockPill.className = "pill pill-locked mono";
    lockPill.textContent = "ORG LOCKED";
    lockPill.title = "Mandatory organization tile (Tier 1) cannot be removed";
    titleWrap.appendChild(lockPill);
  }
  titleWrap.appendChild(healthPill);

  const actions = document.createElement("div");
  actions.className = "portico-slot-actions";

  const headerRetryBtn = document.createElement("button");
  headerRetryBtn.type = "button";
  headerRetryBtn.className = "portico-slot-btn";
  headerRetryBtn.dataset.slotRetry = "true";
  headerRetryBtn.textContent = "Retry";
  headerRetryBtn.hidden = true;
  actions.appendChild(headerRetryBtn);

  if (composable && channel && opts.usesChannel !== false) {
    const normalizedCh = normalizeTileChannel(channel, true);
    const sel = document.createElement("select");
    sel.className = "portico-channel-select";
    sel.setAttribute("aria-label", "Portlet Link Group");
    sel.title = "Sync selection context with other portlets on the same link group";
    for (const entry of PORTLET_LINK_CHANNELS) {
      const opt = document.createElement("option");
      opt.value = entry.value;
      opt.textContent = entry.label;
      opt.selected = entry.value === normalizedCh;
      sel.appendChild(opt);
    }
    if (!PORTLET_LINK_CHANNELS.some((entry) => entry.value === normalizedCh)) {
      const customOpt = document.createElement("option");
      customOpt.value = normalizedCh;
      customOpt.textContent = `Link: ${normalizedCh}`;
      customOpt.selected = true;
      sel.appendChild(customOpt);
    }
    sel.addEventListener("change", () => {
      slot.setAttribute("channel", sel.value);
      const child = slot.querySelector(".portico-slot-content > *");
      if (child) child.setAttribute("channel", sel.value);
      opts.onChannelChange?.(slot.getAttribute("tile-id"), sel.value);
    });
    actions.appendChild(sel);
  }

  if (composable && !locked && typeof opts.onMove === "function") {
    const moveLeftBtn = document.createElement("button");
    moveLeftBtn.type = "button";
    moveLeftBtn.className = "portico-slot-btn";
    moveLeftBtn.dataset.slotMove = "left";
    moveLeftBtn.textContent = "←";
    moveLeftBtn.title = "Move portlet earlier";
    moveLeftBtn.setAttribute("aria-label", `Move ${title} earlier`);
    if (opts.canMoveLeft === false) moveLeftBtn.disabled = true;
    moveLeftBtn.addEventListener("click", () => {
      opts.onMove(slot.getAttribute("tile-id"), -1);
    });
    const moveRightBtn = document.createElement("button");
    moveRightBtn.type = "button";
    moveRightBtn.className = "portico-slot-btn";
    moveRightBtn.dataset.slotMove = "right";
    moveRightBtn.textContent = "→";
    moveRightBtn.title = "Move portlet later";
    moveRightBtn.setAttribute("aria-label", `Move ${title} later`);
    if (opts.canMoveRight === false) moveRightBtn.disabled = true;
    moveRightBtn.addEventListener("click", () => {
      opts.onMove(slot.getAttribute("tile-id"), 1);
    });
    actions.append(moveLeftBtn, moveRightBtn);
  }

  if (composable && !locked && typeof opts.onToggleWidth === "function") {
    const currentCols = Number(opts.cols) || 6;
    const isFullWidth = currentCols >= 12;
    const widthBtn = document.createElement("button");
    widthBtn.type = "button";
    widthBtn.className = "portico-slot-btn";
    widthBtn.dataset.slotWidth = "true";
    widthBtn.textContent = isFullWidth ? "Half" : "Wide";
    widthBtn.title = isFullWidth ? "Switch to half-width (6 columns)" : "Expand to full width (12 columns)";
    widthBtn.addEventListener("click", () => {
      opts.onToggleWidth(slot.getAttribute("tile-id"));
    });
    actions.appendChild(widthBtn);
  }

  if (zoomable) {
    const zoomBtn = document.createElement("button");
    zoomBtn.type = "button";
    zoomBtn.className = "portico-slot-btn";
    zoomBtn.dataset.slotZoom = "true";
    zoomBtn.textContent = "Maximize";
    zoomBtn.addEventListener("click", () => {
      setMaximized(slot, !slot.classList.contains("is-maximized"));
    });
    actions.appendChild(zoomBtn);
  }

  if (composable && !locked) {
    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "portico-slot-btn portico-slot-btn-danger";
    rmBtn.dataset.slotRemove = "true";
    rmBtn.textContent = "Remove";
    rmBtn.addEventListener("click", () => {
      if (getActiveZoomSlot() === slot) setMaximized(slot, false);
      opts.onRemove?.(slot.getAttribute("tile-id"));
    });
    actions.appendChild(rmBtn);
  }

  header.append(titleWrap, actions);

  const body = document.createElement("div");
  body.className = "portico-slot-body";

  const degradedHost = document.createElement("div");
  degradedHost.className = "portico-slot-degraded-host";
  const fallbackHost = document.createElement("div");
  fallbackHost.className = "portico-slot-fallback-host";
  fallbackHost.hidden = true;
  const contentHost = document.createElement("div");
  contentHost.className = "portico-slot-content";

  const tileId = slot.getAttribute("tile-id") || slot.getAttribute("widget-id") || title;
  let lastReportedState = null;
  let hasBeenUnhealthy = false;

  const reportSlotTelemetry = (state, meta = {}) => {
    if (state === lastReportedState) return;
    if (state === SLOT_HEALTH.HEALTHY && !hasBeenUnhealthy) {
      lastReportedState = state;
      return;
    }
    if (state === SLOT_HEALTH.FAILED || state === SLOT_HEALTH.DEGRADED) {
      hasBeenUnhealthy = true;
    }
    lastReportedState = state;
    try {
      fetch("/api/telemetry/slot-health", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        keepalive: true,
        body: JSON.stringify({
          tile_id: tileId,
          runtime,
          state,
          code: meta.code || "",
          message: meta.message || "",
        }),
      }).catch(() => {});
    } catch {
      /* ignore telemetry errors */
    }
  };

  const updateHeaderHealth = (state, meta = {}) => {
    slot.dataset.slotHealth = state;
    if (state === SLOT_HEALTH.FAILED) {
      healthPill.textContent = "FAILED · ISOLATED";
      healthPill.className = "pill pill-danger mono";
      healthPill.hidden = false;
      headerRetryBtn.hidden = false;
    } else if (state === SLOT_HEALTH.DEGRADED) {
      healthPill.textContent = "DEGRADED";
      healthPill.className = "pill pill-warning mono";
      healthPill.hidden = false;
      headerRetryBtn.hidden = false;
    } else if (state === SLOT_HEALTH.RECOVERING) {
      healthPill.textContent = "RECOVERING…";
      healthPill.className = "pill pill-info mono";
      healthPill.hidden = false;
      headerRetryBtn.hidden = true;
    } else {
      healthPill.hidden = true;
      headerRetryBtn.hidden = true;
    }
    reportSlotTelemetry(state, meta);
  };

  let recoverFn = () => {};

  if (isIframe) {
    const machine = createSlotResilienceMachine({
      baseDelayMs: 2000,
      maxDelayMs: 30000,
      maxAutoRetries: 3,
    });
    const timeoutMs = (() => {
      const n = Number(slot.getAttribute("timeout-ms"));
      return Number.isFinite(n) && n >= 500 ? n : 6000;
    })();
    const baseSrc = slot.getAttribute("src") || config.devHarnessDefaults?.defaultIframeSrc || "";
    let watchdogTimer = null;
    let retryTimer = null;
    let retrySeq = 0;

    const clearTimers = () => {
      if (watchdogTimer) {
        clearTimeout(watchdogTimer);
        watchdogTimer = null;
      }
      if (retryTimer) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }
    };

    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
    iframe.setAttribute("title", title);
    body.style.padding = "0";
    const skelHost = document.createElement("div");
    skelHost.className = "portico-slot-skeleton-host";
    skelHost.innerHTML = SLOT_SKELETON_HTML;
    contentHost.append(skelHost, iframe);
    let iframeLoadStartedAt = performance.now();
    const clearIframeSkeleton = () => {
      slot.removeAttribute("data-slot-loading");
      skelHost.hidden = true;
    };

    const applyIframeHealth = (snap) => {
      updateHeaderHealth(snap.state, {
        code: snap.lastError?.code || "",
        message: snap.lastError?.message || "",
      });
      if (retryTimer) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }

      if (snap.state === SLOT_HEALTH.FAILED) {
        iframe.hidden = true;
        try {
          iframe.src = "about:blank";
        } catch {
          /* ignore */
        }
        degradedHost.replaceChildren();
        fallbackHost.hidden = false;
        fallbackHost.innerHTML = buildFailClosedCardHtml({
          title,
          runtime: "iframe",
          code: snap.lastError?.code || "ERR_IFRAME_LOAD",
          message: snap.lastError?.message || "Embedded iframe portlet failed to render.",
          endpoint: snap.lastError?.source || baseSrc,
          consecutiveFailures: snap.consecutiveFailures,
          circuitOpen: snap.circuitOpen,
          nextRetryMs: snap.nextRetryMs,
        });
      } else if (snap.state === SLOT_HEALTH.DEGRADED) {
        iframe.hidden = false;
        fallbackHost.replaceChildren();
        fallbackHost.hidden = true;
        degradedHost.innerHTML = buildDegradedBannerHtml({
          code: snap.lastError?.code || "ERR_IFRAME_DEGRADED",
          message:
            snap.lastError?.message ||
            "Embedded portlet reported a partial degradation — showing cached view.",
          circuitOpen: snap.circuitOpen,
          nextRetryMs: snap.nextRetryMs,
        });
      } else {
        iframe.hidden = false;
        degradedHost.replaceChildren();
        fallbackHost.replaceChildren();
        fallbackHost.hidden = true;
      }

      if (
        (snap.state === SLOT_HEALTH.FAILED || snap.state === SLOT_HEALTH.DEGRADED) &&
        !snap.circuitOpen &&
        snap.nextRetryMs &&
        slot.isConnected
      ) {
        retryTimer = setTimeout(() => {
          retryTimer = null;
          if (!slot.isConnected || document.visibilityState === "hidden") return;
          loadIframe({ manual: false });
        }, snap.nextRetryMs);
      }
    };

    const buildLoadUrl = ({ stripFault = false } = {}) => {
      const raw = slot.getAttribute("src") || baseSrc;
      if (!raw) return "about:blank";
      try {
        const u = new URL(raw, window.location.origin);
        if (stripFault) u.searchParams.delete("fault");
        if (retrySeq > 0) u.searchParams.set("_portico_retry", String(retrySeq));
        return `${u.pathname}${u.search}`;
      } catch {
        return raw;
      }
    };

    const loadIframe = ({ manual = false, stripFault = false, resetCircuit = manual } = {}) => {
      clearTimers();
      slot.setAttribute("data-slot-loading", "true");
      skelHost.hidden = false;
      iframeLoadStartedAt = performance.now();
      if (manual || resetCircuit || machine.snapshot().state !== SLOT_HEALTH.HEALTHY) {
        retrySeq += 1;
        applyIframeHealth(machine.beginRecovery({ manual, resetCircuit }));
      }
      iframe.hidden = false;
      const targetUrl = buildLoadUrl({ stripFault });
      if (stripFault && targetUrl !== "about:blank") {
        slot.setAttribute(
          "src",
          targetUrl.replace(/([?&])_portico_retry=\d+&?/, "$1").replace(/[?&]$/, ""),
        );
      }
      watchdogTimer = setTimeout(() => {
        watchdogTimer = null;
        if (!slot.isConnected) return;
        clearIframeSkeleton();
        window.__porticoTelemetry?.recordError?.(tileId, "ERR_IFRAME_TIMEOUT", "Iframe timed out");
        applyIframeHealth(
          machine.recordCompleteFailure({
            code: "ERR_IFRAME_TIMEOUT",
            message: `Embedded iframe timed out after ${Math.round(timeoutMs / 1000)}s.`,
            source: targetUrl,
          }),
        );
      }, timeoutMs);
      iframe.src = targetUrl;
    };

    iframe.addEventListener("load", () => {
      if (iframe.src === "about:blank" || iframe.hidden) return;
      clearIframeSkeleton();
      if (watchdogTimer) {
        clearTimeout(watchdogTimer);
        watchdogTimer = null;
      }
      try {
        const doc = iframe.contentDocument;
        const errMarker = doc?.body?.getAttribute?.("data-pt-iframe-error");
        if (errMarker) {
          window.__porticoTelemetry?.recordError?.(tileId, errMarker, "Iframe error page");
          applyIframeHealth(
            machine.recordCompleteFailure({
              code: errMarker,
              message: doc.body.textContent?.trim() || "Iframe upstream returned an error page.",
              source: iframe.src,
            }),
          );
          return;
        }
        if (doc && doc.body && doc.body.childNodes.length === 0 && !doc.body.textContent?.trim()) {
          window.__porticoTelemetry?.recordError?.(tileId, "ERR_IFRAME_EMPTY", "Iframe empty");
          applyIframeHealth(
            machine.recordCompleteFailure({
              code: "ERR_IFRAME_EMPTY",
              message: "Embedded iframe rendered an empty document.",
              source: iframe.src,
            }),
          );
          return;
        }
      } catch {
        // Cross-origin iframe: rely on load/error/watchdog/postMessage signals.
      }
      window.__porticoTelemetry?.recordMount?.(tileId, performance.now() - iframeLoadStartedAt, {
        runtime: "iframe",
      });
      if (machine.snapshot().state !== SLOT_HEALTH.DEGRADED) {
        applyIframeHealth(machine.markHealthy());
      }
    });

    iframe.addEventListener("error", () => {
      clearTimers();
      applyIframeHealth(
        machine.recordCompleteFailure({
          code: "ERR_IFRAME_NETWORK",
          message: "Browser failed to load embedded iframe resource.",
          source: slot.getAttribute("src") || baseSrc,
        }),
      );
    });

    const onMessage = (ev) => {
      if (!slot.isConnected) {
        window.removeEventListener("message", onMessage);
        clearTimers();
        return;
      }
      if (ev.source !== iframe.contentWindow) return;
      const data = ev.data;
      if (!data || typeof data !== "object") return;
      if (data.topic === "portico.event.v1.iframe_ready") {
        if (watchdogTimer) {
          clearTimeout(watchdogTimer);
          watchdogTimer = null;
        }
        applyIframeHealth(machine.markHealthy());
      } else if (data.topic === "portico.event.v1.iframe_degraded") {
        applyIframeHealth(
          machine.recordPartialFailure({
            code: data.detail?.code || "ERR_IFRAME_DEGRADED",
            message:
              data.detail?.message || "Embedded portlet reported a partial degradation.",
            source: slot.getAttribute("src") || baseSrc,
          }),
        );
      } else if (data.topic === "portico.event.v1.iframe_error") {
        clearTimers();
        applyIframeHealth(
          machine.recordCompleteFailure({
            code: data.detail?.code || "ERR_IFRAME_RUNTIME",
            message: data.detail?.message || "Uncaught runtime error inside embedded iframe.",
            source: slot.getAttribute("src") || baseSrc,
          }),
        );
      }
    };
    window.addEventListener("message", onMessage);

    const onConnectivityRestored = () => {
      if (!slot.isConnected) {
        window.removeEventListener("online", onConnectivityRestored);
        document.removeEventListener("visibilitychange", onVisibilityResume);
        return;
      }
      const st = machine.snapshot().state;
      if (st === SLOT_HEALTH.FAILED || st === SLOT_HEALTH.DEGRADED) {
        loadIframe({ manual: false, stripFault: false, resetCircuit: true });
      }
    };
    const onVisibilityResume = () => {
      if (document.visibilityState === "visible") {
        onConnectivityRestored();
      }
    };
    window.addEventListener("online", onConnectivityRestored);
    document.addEventListener("visibilitychange", onVisibilityResume);

    recoverFn = ({ manual = true, hard = false } = {}) => {
      loadIframe({ manual, stripFault: manual || hard, resetCircuit: manual || hard });
    };

    slot.porticoInjectFault = (faultKind) => {
      const currentSrc = slot.getAttribute("src") || baseSrc;
      if (!currentSrc) return;
      const u = new URL(currentSrc, window.location.origin);
      if (faultKind === "recover") {
        u.searchParams.delete("fault");
        slot.setAttribute("src", `${u.pathname}${u.search}`);
        loadIframe({ manual: true, stripFault: true, resetCircuit: true });
        return;
      }
      u.searchParams.set("fault", faultKind);
      slot.setAttribute("src", `${u.pathname}${u.search}`);
      loadIframe({ manual: false, stripFault: false, resetCircuit: false });
    };

    if (
      slot.getAttribute("lazy") === "viewport" &&
      typeof IntersectionObserver === "function"
    ) {
      slot.setAttribute("data-slot-loading", "true");
      skelHost.hidden = false;
      const io = new IntersectionObserver(
        (entries) => {
          if (entries.some((e) => e.isIntersecting)) {
            io.disconnect();
            loadIframe({ manual: false });
          }
        },
        { rootMargin: "150px" },
      );
      io.observe(slot);
    } else {
      loadIframe({ manual: false });
    }
  } else {
    const slotMountStart = performance.now();
    while (slot.firstChild) contentHost.appendChild(slot.firstChild);
    queueMicrotask(() => {
      window.__porticoTelemetry?.recordMount?.(tileId, performance.now() - slotMountStart, {
        runtime,
      });
    });

    slot.addEventListener("portico.event.v1.slot_health", (ev) => {
      ev.stopPropagation();
      const state = ev.detail?.state || SLOT_HEALTH.HEALTHY;
      updateHeaderHealth(state, {
        code: ev.detail?.lastError?.code || "",
        message: ev.detail?.lastError?.message || "",
      });
    });

    slot.addEventListener("portico.event.v1.mfe_error", (ev) => {
      ev.stopPropagation();
      updateHeaderHealth(SLOT_HEALTH.FAILED, {
        code: "ERR_MFE_RUNTIME",
        message: String(ev.detail?.error || "Widget runtime exception"),
      });
    });

    const initialChildHealth = contentHost
      .querySelector("[data-slot-health]")
      ?.getAttribute("data-slot-health");
    if (initialChildHealth && initialChildHealth !== SLOT_HEALTH.HEALTHY) {
      updateHeaderHealth(initialChildHealth, { code: "ERR_SLOT_INITIAL_FAIL" });
    }

    slot.porticoInjectFault = (faultKind) => {
      const rs = contentHost.querySelector("portico-render-slot");
      if (!rs) return;
      if (faultKind === "recover") {
        rs.recover?.({ manual: true, hard: true });
        return;
      }
      if (faultKind === "degraded") {
        const curSse = rs.getAttribute("sse");
        if (curSse) {
          const u = new URL(curSse, window.location.origin);
          u.searchParams.set("fault", "error");
          rs.setAttribute("sse", `${u.pathname}${u.search}`);
        }
        return;
      }
      const curSrc = rs.getAttribute("src");
      if (curSrc) {
        const u = new URL(curSrc, window.location.origin);
        u.searchParams.set("fault", "error");
        rs.setAttribute("src", `${u.pathname}${u.search}`);
      }
    };

    recoverFn = ({ manual = true, hard = false } = {}) => {
      const child = contentHost.firstElementChild;
      if (child && typeof child.recover === "function") {
        updateHeaderHealth(SLOT_HEALTH.RECOVERING);
        child.recover({ manual, hard });
      } else if (typeof slot._porticoRetryImport === "function") {
        slot._porticoRetryImport();
      } else if (child && typeof child.refresh === "function") {
        updateHeaderHealth(SLOT_HEALTH.RECOVERING);
        child.refresh();
      }
    };
  }

  slot.porticoRecover = recoverFn;
  slot.porticoFailClosed = ({ code, message, endpoint, onRetry } = {}) => {
    updateHeaderHealth(SLOT_HEALTH.FAILED);
    contentHost.hidden = true;
    degradedHost.replaceChildren();
    fallbackHost.hidden = false;
    fallbackHost.innerHTML = buildFailClosedCardHtml({
      title,
      runtime,
      code: code || "ERR_MODULE_LOAD",
      message: message || "Failed to load portlet module.",
      endpoint: endpoint || "",
      consecutiveFailures: 1,
      circuitOpen: false,
    });
    if (typeof onRetry === "function") {
      slot._porticoRetryImport = async () => {
        updateHeaderHealth(SLOT_HEALTH.RECOVERING);
        try {
          await onRetry();
          fallbackHost.replaceChildren();
          fallbackHost.hidden = true;
          contentHost.hidden = false;
          updateHeaderHealth(SLOT_HEALTH.HEALTHY);
        } catch (err) {
          slot.porticoFailClosed({
            code: code || "ERR_MODULE_LOAD",
            message: String(err?.message ?? err),
            endpoint,
            onRetry,
          });
        }
      };
    }
  };

  headerRetryBtn.addEventListener("click", () => recoverFn({ manual: true, hard: false }));
  body.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-pt-recover]");
    if (!btn) return;
    ev.preventDefault();
    const kind = btn.getAttribute("data-pt-recover");
    recoverFn({ manual: true, hard: kind === "reload" });
  });

  body.append(degradedHost, fallbackHost, contentHost);
  slot.append(header, body);
}

/**
 * Initialize the Composable Workspace grid, named views, tabs, split-pane compare,
 * ETag `If-Match` / 409 server merge, Undo toast on tile removal, and live entitlement sanitization.
 */
export function initComposableWorkspace(config = {}) {
  const grid = document.getElementById("portico-composable-grid");
  const catalogNode = document.getElementById("portico-widget-catalog");
  if (!grid || !catalogNode) return;

  const catalog = JSON.parse(catalogNode.textContent || "[]");
  const byId = new Map(catalog.map((w) => [w.id, w]));
  const principal = getActivePrincipal(config, grid);
  const viewSelect = document.getElementById("workspace-view-select");
  const newViewBtn = document.getElementById("workspace-new-view-btn");
  const deleteViewBtn = document.getElementById("workspace-delete-view-btn");
  const splitToggleBtn = document.getElementById("workspace-split-toggle");
  const tabsEl = document.getElementById("portico-workspace-tabs");

  const workspaceLabels = {
    default: "Default Workspace",
    ...(config.workspaceLabels || {}),
  };
  const builtinViews = new Set(Object.keys(workspaceLabels));
  const lockedTileIds = new Set(
    Array.isArray(config.lockedTileIds) ? config.lockedTileIds : ["t-org-compliance-lock"],
  );

  let splitMode = false;
  let openTabs = Array.from(builtinViews);

  const normalizeView = (raw) => {
    const s = String(raw || "default")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return s || "default";
  };

  let activeView = normalizeView(new URLSearchParams(window.location.search).get("workspace"));
  const storageKeyFor = (view) =>
    view === "default" ? `portico.workspace.v1.${principal}` : `portico.workspace.v1.${principal}.${view}`;

  const defaultTiles = () => {
    if (Array.isArray(config.defaultWorkspaceTiles) && config.defaultWorkspaceTiles.length > 0) {
      return config.defaultWorkspaceTiles
        .map((t) => ({ ...t }))
        .filter((t) => byId.has(t.widgetId));
    }
    return catalog.slice(0, 2).map((w, idx) => ({
      tileId: `t-default-${idx + 1}`,
      widgetId: w.id,
      channel: w.uses_channel === false ? "" : "default",
      locked: Boolean(w.locked),
    }));
  };

  let tiles = defaultTiles();
  try {
    const saved = JSON.parse(localStorage.getItem(storageKeyFor(activeView)) || "null");
    if (Array.isArray(saved) && saved.length > 0) {
      tiles = saved.filter((t) => byId.has(t.widgetId));
    }
  } catch {
    tiles = defaultTiles();
  }

  const layoutApiUrlFor = (view) =>
    `/api/workspace/layout?principal=${encodeURIComponent(principal)}&name=${encodeURIComponent(view)}`;

  const syncViewSelect = (viewsMeta) => {
    if (!viewSelect) return;
    const names = new Set([...builtinViews, activeView]);
    if (Array.isArray(viewsMeta)) {
      for (const v of viewsMeta) {
        if (v?.name) names.add(String(v.name));
      }
    }
    viewSelect.replaceChildren();
    for (const name of names) {
      const opt = document.createElement("option");
      opt.value = name;
      opt.textContent = workspaceLabels[name] || name;
      opt.selected = name === activeView;
      viewSelect.appendChild(opt);
    }
    if (deleteViewBtn) {
      deleteViewBtn.disabled = builtinViews.has(activeView);
    }
    if (!openTabs.includes(activeView)) openTabs.push(activeView);
    if (tabsEl) {
      tabsEl.replaceChildren();
      for (const name of openTabs) {
        const isBuiltin = builtinViews.has(name);
        const tabBtn = document.createElement("button");
        tabBtn.type = "button";
        tabBtn.role = "tab";
        tabBtn.className = `portico-ws-tab${name === activeView ? " is-active" : ""}`;
        tabBtn.setAttribute("aria-selected", String(name === activeView));
        tabBtn.dataset.wsTab = name;
        tabBtn.textContent = workspaceLabels[name] || name;
        tabBtn.addEventListener("click", () => {
          if (name !== activeView) loadViewFromServer(name);
        });
        if (!isBuiltin) {
          const closeSpan = document.createElement("span");
          closeSpan.className = "portico-ws-tab-close";
          closeSpan.textContent = "×";
          closeSpan.title = "Close tab";
          closeSpan.addEventListener("click", (e) => {
            e.stopPropagation();
            openTabs = openTabs.filter((t) => t !== name);
            if (activeView === name) loadViewFromServer("default");
            else syncViewSelect([]);
          });
          tabBtn.appendChild(closeSpan);
        }
        tabsEl.appendChild(tabBtn);
      }
    }
  };

  let currentVersion = 1;
  const persist = () => {
    try {
      localStorage.setItem(storageKeyFor(activeView), JSON.stringify(tiles));
    } catch {
      /* ignore */
    }
    fetch(layoutApiUrlFor(activeView), {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        "If-Match": `"v${currentVersion}"`,
      },
      body: JSON.stringify({ name: activeView, tiles, expected_version: currentVersion }),
    })
      .then(async (r) => {
        const d = await r.json().catch(() => null);
        if (r.status === 409 && d) {
          if (typeof d.current_version === "number") currentVersion = d.current_version;
          if (Array.isArray(d.merged_tiles)) {
            tiles = d.merged_tiles.filter((t) => byId.has(t.widgetId));
            render();
          }
          showToast(`Workspace conflict (v${d.current_version}) — merged latest server state`);
          return null;
        }
        return r.ok ? d : null;
      })
      .then((d) => {
        if (d) {
          if (typeof d.version === "number") currentVersion = d.version;
          if (Array.isArray(d.merged_tiles)) {
            tiles = d.merged_tiles.filter((t) => byId.has(t.widgetId));
          }
        }
      })
      .catch(() => {
        /* localStorage fallback remains intact */
      });
  };

  const render = () => {
    grid.replaceChildren();
    const builtSlots = [];
    for (const t of tiles) {
      const spec = byId.get(t.widgetId);
      if (!spec) continue;
      const isLocked = Boolean(t.locked || lockedTileIds.has(t.tileId));
      const slot = document.createElement(spec.is_iframe ? "portico-iframe-slot" : "portico-slot");
      slot.setAttribute("tile-id", t.tileId);
      slot.setAttribute("widget-id", spec.id);
      slot.setAttribute("title", spec.title);
      slot.setAttribute("runtime", spec.runtime);
      slot.setAttribute("zoomable", String(Boolean(spec.zoomable)));
      slot.setAttribute("composable", "true");
      const usesChannel = spec.uses_channel !== false;
      const effectiveChannel = normalizeTileChannel(
        t.channel || (usesChannel ? spec.default_channel || "default" : ""),
        usesChannel,
      );
      if (isLocked) slot.setAttribute("locked", "true");
      if (effectiveChannel) slot.setAttribute("channel", effectiveChannel);
      slot.style.setProperty("--portico-cols", String(t.cols || spec.min_cols || 6));

      // Replay-Buffered Late-Subscriber Hydration: seed newly mounted tile with last symbol on its channel!
      const lastSymEv =
        bus.getLast("portico.event.v1.symbol_selected", effectiveChannel || "default") ||
        bus.getLast("portico.event.v1.symbol_selected", "global");
      const hydratedSymbol = lastSymEv?.payload?.symbol || "ALL";

      if (spec.is_iframe) {
        const iframeSym =
          hydratedSymbol === "ALL" ? config.defaultSymbol || "" : hydratedSymbol;
        const iframeSrc = iframeSym
          ? `${spec.entry}${spec.entry.includes("?") ? "&" : "?"}symbol=${encodeURIComponent(iframeSym)}`
          : spec.entry;
        slot.setAttribute("src", iframeSrc);
        slot.setAttribute("lazy", "viewport");
      } else if (spec.is_render_slot) {
        const el = document.createElement("portico-render-slot");
        el.setAttribute("src", spec.entry);
        if (spec.sse) el.setAttribute("sse", spec.sse);
        el.setAttribute("principal", principal);
        el.setAttribute("symbol", hydratedSymbol);
        el.setAttribute("display-mode", "compact");
        el.setAttribute("lazy", "viewport");
        if (effectiveChannel) el.setAttribute("channel", effectiveChannel);
        slot.appendChild(el);
      } else {
        const el = document.createElement(spec.tag);
        el.setAttribute("principal", principal);
        el.setAttribute("symbol", hydratedSymbol);
        el.setAttribute("display-mode", "compact");
        el.setAttribute("api-base", "");
        if (effectiveChannel) el.setAttribute("channel", effectiveChannel);
        slot.appendChild(el);
      }

      enhanceSlot(slot, {
        config,
        composable: true,
        usesChannel,
        locked: isLocked,
        onChannelChange: (id, ch) => {
          const item = tiles.find((x) => x.tileId === id);
          if (item) {
            item.channel = ch;
            persist();
          }
        },
        onRemove: (id) => {
          const target = tiles.find((x) => x.tileId === id);
          if (target?.locked || lockedTileIds.has(id)) {
            showToast("Mandatory Org tile cannot be removed (Tier-1 Locked)");
            return;
          }
          if (target?.widgetId) {
            fetch(config.telemetryEndpoint || "/api/telemetry/rum", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              keepalive: true,
              body: JSON.stringify({
                page: "/workspace",
                events: [{ kind: "removal", widget_id: target.widgetId, duration_ms: 0 }],
              }),
            }).catch(() => {});
          }
          const removedIndex = tiles.findIndex((x) => x.tileId === id);
          const removedTile = removedIndex >= 0 ? { ...tiles[removedIndex] } : null;
          tiles = tiles.filter((x) => x.tileId !== id);
          persist();
          render();
          if (removedTile) {
            const label = byId.get(removedTile.widgetId)?.title || removedTile.widgetId;
            showToast(`Removed "${label}"`, {
              undoLabel: "Undo (5s)",
              durationMs: 5000,
              onUndo: () => {
                if (!tiles.some((x) => x.tileId === removedTile.tileId)) {
                  const idx = Math.min(Math.max(removedIndex, 0), tiles.length);
                  tiles.splice(idx, 0, removedTile);
                  persist();
                  render();
                  showToast(`Restored "${label}"`);
                }
              },
            });
          }
        },
      });
      builtSlots.push(slot);
    }

    if (splitMode && builtSlots.length >= 2) {
      const splitEl = document.createElement("portico-split-pane");
      splitEl.setAttribute("storage-key", "portico.workspace.split.v1");
      splitEl.style.gridColumn = "1 / -1";
      builtSlots[0].setAttribute("slot", "primary");
      builtSlots[1].setAttribute("slot", "secondary");
      splitEl.append(builtSlots[0], builtSlots[1]);
      grid.appendChild(splitEl);
      for (const rest of builtSlots.slice(2)) grid.appendChild(rest);
    } else {
      for (const s of builtSlots) grid.appendChild(s);
    }
  };

  splitToggleBtn?.addEventListener("click", () => {
    splitMode = !splitMode;
    splitToggleBtn.classList.toggle("btn-primary", splitMode);
    splitToggleBtn.setAttribute("aria-pressed", String(splitMode));
    render();
    showToast(
      splitMode
        ? "Split-Pane compare enabled (drag divider or use arrow keys)"
        : "Returned to Bento Grid layout",
    );
  });

  const loadViewFromServer = async (view) => {
    activeView = normalizeView(view);
    syncUrlParamsDebounced({ workspace: activeView === "default" ? null : activeView });
    try {
      const res = await fetch(layoutApiUrlFor(activeView), { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      if (typeof data.version === "number") currentVersion = data.version;
      syncViewSelect(data.views);
      const next = Array.isArray(data.merged_tiles)
        ? data.merged_tiles.filter((t) => byId.has(t.widgetId))
        : Array.isArray(data.tiles)
          ? data.tiles.filter((t) => byId.has(t.widgetId))
          : defaultTiles();
      if (next.length > 0) {
        tiles = next;
        try {
          localStorage.setItem(storageKeyFor(activeView), JSON.stringify(tiles));
        } catch {
          /* ignore */
        }
        render();
      }
    } catch {
      /* keep local layout */
    }
  };

  viewSelect?.addEventListener("change", () => {
    loadViewFromServer(viewSelect.value);
    showToast(`Switched workspace view to "${viewSelect.value}"`);
  });

  newViewBtn?.addEventListener("click", async () => {
    const raw = await promptTextModal({
      title: "New Workspace View",
      label: "View name (e.g. view-a, ops-watch)",
      placeholder: "ops-watch",
      confirmLabel: "Create View",
    });
    if (!raw) return;
    const name = normalizeView(raw);
    activeView = name;
    syncViewSelect([{ name }]);
    syncUrlParamsDebounced({ workspace: activeView });
    persist();
    showToast(`Created named workspace "${activeView}"`);
  });

  deleteViewBtn?.addEventListener("click", async () => {
    if (builtinViews.has(activeView)) {
      return;
    }
    const deleting = activeView;
    localStorage.removeItem(storageKeyFor(deleting));
    await fetch(layoutApiUrlFor(deleting), { method: "DELETE" }).catch(() => {});
    showToast(`Deleted custom workspace "${deleting}"`);
    await loadViewFromServer("default");
  });

  document.querySelectorAll("[data-add-widget]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const wid = btn.getAttribute("data-add-widget");
      const spec = byId.get(wid);
      if (!spec) return;
      const tileChannel = spec.uses_channel === false ? "" : spec.default_channel ?? "default";
      tiles.push({
        tileId: `t-${wid}-${Date.now()}`,
        widgetId: wid,
        channel: tileChannel,
        locked: false,
      });
      persist();
      render();
      const replayed = bus.getLast("portico.event.v1.symbol_selected", tileChannel || "default");
      showToast(
        replayed?.payload?.symbol
          ? `Added ${wid} (hydrated with active symbol ${replayed.payload.symbol} from replay bus)`
          : `Added ${wid} tile to "${activeView}"`,
      );
    });
  });

  document.getElementById("workspace-reset-btn")?.addEventListener("click", async () => {
    localStorage.removeItem(storageKeyFor(activeView));
    await fetch(layoutApiUrlFor(activeView), { method: "DELETE" }).catch(() => {});
    await loadViewFromServer(activeView);
    showToast(`Workspace "${activeView}" reset to role defaults`);
  });

  // Live Permission Sanitization: strip unauthorized tiles & close drawers immediately on Cedar/OBO SSE!
  const sanitizeLiveEntitlements = async () => {
    try {
      const res = await fetch(`/api/entitlements?principal=${encodeURIComponent(principal)}`, {
        cache: "no-store",
      });
      if (!res.ok) return;
      const ent = await res.json();
      const allowedSet = new Set(
        Array.isArray(ent.allowed_widget_ids) ? ent.allowed_widget_ids : [],
      );
      const before = tiles.length;
      tiles = tiles.filter((t) => allowedSet.has(t.widgetId));
      if (tiles.length < before) {
        render();
        showToast(
          `Permission sanitization removed ${before - tiles.length} newly unauthorized tile(s)`,
        );
      }
      document.getElementById("portico-quick-peek")?.setAttribute("hidden", "");
      document.getElementById("portico-drawer-backdrop")?.setAttribute("hidden", "");
    } catch {
      /* ignore transient fetch error */
    }
  };
  window.addEventListener("portico.event.v1.policy_reloaded", sanitizeLiveEntitlements);
  window.addEventListener("portico.event.v1.revocation_changed", sanitizeLiveEntitlements);

  syncViewSelect([]);
  render();
  loadViewFromServer(activeView);
}

const loadedLazyWidgetEntries = new Set();

function ensureWidgetModuleLoaded(spec) {
  if (!spec || spec.is_iframe || spec.is_render_slot) return;
  if (!spec.tag || !spec.entry || !spec.entry.startsWith("/")) return;
  if (typeof customElements !== "undefined" && customElements.get(spec.tag)) return;
  if (loadedLazyWidgetEntries.has(spec.entry)) return;
  loadedLazyWidgetEntries.add(spec.entry);
  const assetV =
    document.querySelector('meta[name="portico-asset-v"]')?.getAttribute("content") || "1";
  const sep = spec.entry.includes("?") ? "&" : "?";
  import(`${spec.entry}${sep}v=${encodeURIComponent(assetV)}`).catch((err) => {
    loadedLazyWidgetEntries.delete(spec.entry);
    console.warn(`[portico-portal] lazy widget module load failed (${spec.entry}):`, err);
  });
}

function buildComposableTileSlot({
  tile,
  spec,
  principal,
  config,
  locked = false,
  canMoveLeft = false,
  canMoveRight = false,
  onChannelChange,
  onRemove,
  onToggleWidth,
  onMove,
}) {
  const cols = Number(tile.cols || spec.min_cols || 6);
  const slot = document.createElement(spec.is_iframe ? "portico-iframe-slot" : "portico-slot");
  slot.setAttribute("tile-id", tile.tileId);
  slot.setAttribute("widget-id", spec.id);
  const tileAttrs = tile.attrs && typeof tile.attrs === "object" ? tile.attrs : {};
  slot.setAttribute("title", tileAttrs.title || spec.title);
  slot.setAttribute("runtime", spec.runtime);
  slot.setAttribute("zoomable", String(Boolean(spec.zoomable)));
  slot.setAttribute("composable", "true");
  const usesChannel = spec.uses_channel !== false;
  const effectiveChannel = normalizeTileChannel(
    tile.channel || (usesChannel ? spec.default_channel || "default" : ""),
    usesChannel,
  );
  if (locked) slot.setAttribute("locked", "true");
  if (effectiveChannel) slot.setAttribute("channel", effectiveChannel);
  slot.style.setProperty("--portico-cols", String(cols));

  const lastSymEv =
    bus.getLast("portico.event.v1.symbol_selected", effectiveChannel || "default") ||
    bus.getLast("portico.event.v1.symbol_selected", "global");
  const hydratedSymbol = lastSymEv?.payload?.symbol || "ALL";

  if (spec.is_iframe) {
    const iframeSym = hydratedSymbol === "ALL" ? config.defaultSymbol || "" : hydratedSymbol;
    const iframeSrc = iframeSym
      ? `${spec.entry}${spec.entry.includes("?") ? "&" : "?"}symbol=${encodeURIComponent(iframeSym)}`
      : spec.entry;
    slot.setAttribute("src", iframeSrc);
    slot.setAttribute("lazy", "viewport");
  } else if (spec.is_render_slot) {
    const el = document.createElement("portico-render-slot");
    el.setAttribute("src", spec.entry);
    if (spec.sse) el.setAttribute("sse", spec.sse);
    el.setAttribute("principal", principal);
    el.setAttribute("symbol", hydratedSymbol);
    el.setAttribute("display-mode", "compact");
    el.setAttribute("lazy", "viewport");
    if (effectiveChannel) el.setAttribute("channel", effectiveChannel);
    slot.appendChild(el);
  } else {
    ensureWidgetModuleLoaded(spec);
    const el = document.createElement(spec.tag);
    el.setAttribute("principal", principal);
    el.setAttribute("symbol", hydratedSymbol);
    el.setAttribute("display-mode", "compact");
    el.setAttribute("api-base", "");
    if (effectiveChannel) el.setAttribute("channel", effectiveChannel);
    for (const [attrKey, attrVal] of Object.entries(tileAttrs)) {
      if (attrKey && attrKey !== "title" && typeof attrVal === "string" && attrVal.trim()) {
        el.setAttribute(attrKey, attrVal.trim());
      }
    }
    slot.appendChild(el);
  }

  enhanceSlot(slot, {
    config,
    composable: true,
    usesChannel,
    locked,
    cols,
    canMoveLeft,
    canMoveRight,
    onChannelChange,
    onRemove,
    onToggleWidth,
    onMove,
  });

  return slot;
}

/**
 * Initialize the Personalized Home Tabbed Workspace (`/home`):
 * - Tab 0 (`overview`) is always locked and non-editable so every user in a role gets identical KPIs.
 * - Custom tabs (Tab 1..N) can be created, renamed, deleted, and populated with Cedar-entitled portlets.
 */
export function initHomeTabbedWorkspace(config = {}) {
  const tablistEl = document.getElementById("portico-home-tablist");
  const overviewTabBtn = document.getElementById("portico-home-tab-overview");
  const overviewPanel = document.getElementById("portico-home-panel-overview");
  const customPanel = document.getElementById("portico-home-panel-custom");
  const customGrid = document.getElementById("portico-home-custom-grid");
  const catalogNode = document.getElementById("portico-widget-catalog");
  const stateNode = document.getElementById("portico-home-tabs-state");
  if (!tablistEl || !overviewTabBtn || !overviewPanel || !customPanel || !customGrid || !catalogNode) {
    return;
  }

  let catalog = [];
  try {
    const parsed = JSON.parse(catalogNode.textContent || "[]");
    if (Array.isArray(parsed)) catalog = parsed;
  } catch {
    catalog = [];
  }
  const byId = new Map(catalog.map((w) => [w.id, w]));

  let initialState = {};
  try {
    initialState = JSON.parse(stateNode?.textContent || "{}") || {};
  } catch {
    initialState = {};
  }

  const defaultTabId = String(initialState.default_tab_id || "overview");
  const readOnly = Boolean(initialState.read_only);
  const maxTabs = Number(initialState.max_tabs) || 10;
  const principal = getActivePrincipal(config, customGrid);
  const tenant = new URLSearchParams(window.location.search).get("tenant") || "";

  let tabs = Array.isArray(initialState.tabs)
    ? initialState.tabs.map((t) => ({
        id: String(t.id),
        title: String(t.title || t.id),
        tiles: Array.isArray(t.tiles) ? t.tiles.filter((tile) => byId.has(tile.widgetId)) : [],
      }))
    : [];

  const urlRequestedTab = new URLSearchParams(window.location.search).get("tab") || "";
  let activeTabId =
    urlRequestedTab && tabs.some((t) => t.id === urlRequestedTab)
      ? urlRequestedTab
      : initialState.active_tab && tabs.some((t) => t.id === initialState.active_tab)
        ? String(initialState.active_tab)
        : defaultTabId;
  let splitMode = false;

  const newTabBtn = document.getElementById("portico-home-new-tab-btn");
  const newTabForm = document.getElementById("portico-home-new-tab-form");
  const newTabInput = document.getElementById("portico-home-new-tab-input");
  const newTabCancelBtn = document.getElementById("portico-home-new-tab-cancel");

  const activeTitleEl = document.getElementById("portico-home-active-tab-title");
  const activeMetaEl = document.getElementById("portico-home-active-tab-meta");
  const renameBtn = document.getElementById("portico-home-rename-btn");
  const renameForm = document.getElementById("portico-home-rename-form");
  const renameInput = document.getElementById("portico-home-rename-input");
  const renameCancelBtn = document.getElementById("portico-home-rename-cancel");
  const deleteTabBtn = document.getElementById("portico-home-delete-tab-btn");
  const splitToggleBtn = document.getElementById("portico-home-split-toggle");
  const togglePickerBtn = document.getElementById("portico-home-toggle-picker-btn");
  const pickerEl = document.getElementById("portico-home-portlet-picker");
  const pickerFilterInput = document.getElementById("portico-home-picker-filter");
  const pickerCloseBtn = document.getElementById("portico-home-picker-close");
  const emptyCard = document.getElementById("portico-home-custom-empty");

  const apiUrl = (suffix = "") => {
    const params = new URLSearchParams();
    if (principal) params.set("principal", principal);
    if (tenant) params.set("tenant", tenant);
    const qs = params.toString();
    return `/api/home/tabs${suffix}${qs ? `?${qs}` : ""}`;
  };

  const getActiveCustomTab = () =>
    activeTabId === defaultTabId ? null : tabs.find((t) => t.id === activeTabId) || null;

  const setPickerOpen = (open) => {
    if (!pickerEl || !togglePickerBtn || readOnly) return;
    pickerEl.hidden = !open;
    togglePickerBtn.setAttribute("aria-expanded", String(Boolean(open)));
  };

  const closeRenameForm = () => {
    if (!renameForm) return;
    renameForm.hidden = true;
    if (activeTitleEl) activeTitleEl.hidden = false;
    if (activeMetaEl) activeMetaEl.hidden = false;
  };

  const closeNewTabForm = () => {
    if (!newTabForm || !newTabBtn) return;
    newTabForm.hidden = true;
    newTabBtn.hidden = false;
    if (newTabInput) newTabInput.value = "";
  };

  const renderTabButtons = () => {
    // Preserve the locked Tab 0 (`overview`) button untouched; rebuild only custom tab buttons after it.
    Array.from(tablistEl.querySelectorAll("[data-home-tab]")).forEach((el) => {
      if (el.getAttribute("data-home-tab") !== defaultTabId) {
        el.remove();
      }
    });

    const isOverview = activeTabId === defaultTabId;
    overviewTabBtn.classList.toggle("is-active", isOverview);
    overviewTabBtn.setAttribute("aria-selected", String(isOverview));
    overviewTabBtn.setAttribute("tabindex", isOverview ? "0" : "-1");

    for (const tab of tabs) {
      const isSelected = tab.id === activeTabId;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.role = "tab";
      btn.id = `portico-home-tab-${tab.id}`;
      btn.className = `portico-catalog-tab${isSelected ? " is-active" : ""}`;
      btn.setAttribute("aria-selected", String(isSelected));
      btn.setAttribute("aria-controls", "portico-home-panel-custom");
      btn.setAttribute("tabindex", isSelected ? "0" : "-1");
      btn.dataset.homeTab = tab.id;

      const lbl = document.createElement("span");
      lbl.className = "portico-home-tab-label";
      lbl.textContent = tab.title;

      const count = document.createElement("span");
      count.className = "portico-home-tab-count mono";
      count.textContent = String(tab.tiles.length);

      btn.append(lbl, count);
      tablistEl.appendChild(btn);
    }

    if (newTabBtn) {
      newTabBtn.disabled = tabs.length >= maxTabs;
      newTabBtn.title =
        tabs.length >= maxTabs
          ? `Maximum ${maxTabs} custom tabs reached`
          : "Add a configurable personal workspace tab";
    }
  };

  const persistTab = async (tab) => {
    if (readOnly || !tab || tab.id === defaultTabId) return;
    try {
      const res = await fetch(apiUrl(`/${encodeURIComponent(tab.id)}`), {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: tab.title, tiles: tab.tiles }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        showToast(errData?.error || `Could not save tab "${tab.title}"`);
        return;
      }
      const data = await res.json().catch(() => null);
      if (data?.tab && Array.isArray(data.tab.tiles)) {
        tab.tiles = data.tab.tiles.filter((tile) => byId.has(tile.widgetId));
        renderTabButtons();
      }
    } catch {
      showToast(`Network error saving tab "${tab.title}"`);
    }
  };

  const renderCustomTabPanel = () => {
    const tab = getActiveCustomTab();
    closeRenameForm();

    if (!tab) {
      overviewPanel.hidden = false;
      customPanel.hidden = true;
      customGrid.replaceChildren();
      return;
    }

    overviewPanel.hidden = true;
    customPanel.hidden = false;
    customPanel.setAttribute("aria-labelledby", `portico-home-tab-${tab.id}`);
    if (activeTitleEl) activeTitleEl.textContent = tab.title;
    if (activeMetaEl) {
      const n = tab.tiles.length;
      activeMetaEl.textContent = `${n} ${n === 1 ? "portlet" : "portlets"}`;
    }
    if (emptyCard) emptyCard.hidden = tab.tiles.length > 0;

    customGrid.replaceChildren();
    const builtSlots = [];
    tab.tiles.forEach((tile, idx) => {
      const spec = byId.get(tile.widgetId);
      if (!spec) return;
      const slot = buildComposableTileSlot({
        tile,
        spec,
        principal,
        config,
        locked: readOnly,
        canMoveLeft: idx > 0,
        canMoveRight: idx < tab.tiles.length - 1,
        onChannelChange: (id, ch) => {
          const item = tab.tiles.find((x) => x.tileId === id);
          if (item) {
            item.channel = ch;
            persistTab(tab);
          }
        },
        onToggleWidth: (id) => {
          const item = tab.tiles.find((x) => x.tileId === id);
          if (!item) return;
          const cur = Number(item.cols || spec.min_cols || 6);
          if ((spec.min_cols || 6) <= 4) {
            item.cols = cur <= 4 ? 6 : cur < 12 ? 12 : 4;
          } else {
            item.cols = cur >= 12 ? 6 : 12;
          }
          persistTab(tab);
          renderCustomTabPanel();
        },
        onMove: (id, delta) => {
          const curIdx = tab.tiles.findIndex((x) => x.tileId === id);
          const nextIdx = curIdx + delta;
          if (curIdx < 0 || nextIdx < 0 || nextIdx >= tab.tiles.length) return;
          const [moved] = tab.tiles.splice(curIdx, 1);
          tab.tiles.splice(nextIdx, 0, moved);
          persistTab(tab);
          renderCustomTabPanel();
        },
        onRemove: (id) => {
          const removedIndex = tab.tiles.findIndex((x) => x.tileId === id);
          const removedTile = removedIndex >= 0 ? { ...tab.tiles[removedIndex] } : null;
          tab.tiles = tab.tiles.filter((x) => x.tileId !== id);
          persistTab(tab);
          renderTabButtons();
          renderCustomTabPanel();
          if (removedTile) {
            const label = byId.get(removedTile.widgetId)?.title || removedTile.widgetId;
            showToast(`Removed "${label}" from ${tab.title}`, {
              undoLabel: "Undo (5s)",
              durationMs: 5000,
              onUndo: () => {
                if (!tab.tiles.some((x) => x.tileId === removedTile.tileId)) {
                  const insertAt = Math.min(Math.max(removedIndex, 0), tab.tiles.length);
                  tab.tiles.splice(insertAt, 0, removedTile);
                  persistTab(tab);
                  renderTabButtons();
                  renderCustomTabPanel();
                  showToast(`Restored "${label}"`);
                }
              },
            });
          }
        },
      });
      builtSlots.push(slot);
    });

    if (splitMode && builtSlots.length >= 2) {
      const splitEl = document.createElement("portico-split-pane");
      splitEl.setAttribute("storage-key", `portico.home.split.v1.${tab.id}`);
      splitEl.style.gridColumn = "1 / -1";
      builtSlots[0].setAttribute("slot", "primary");
      builtSlots[1].setAttribute("slot", "secondary");
      splitEl.append(builtSlots[0], builtSlots[1]);
      customGrid.appendChild(splitEl);
      for (const rest of builtSlots.slice(2)) customGrid.appendChild(rest);
    } else {
      for (const s of builtSlots) customGrid.appendChild(s);
    }
  };

  const activateTab = (tabId, { syncUrl = true, autoOpenPicker = true } = {}) => {
    const resolvedId =
      tabId !== defaultTabId && tabs.some((t) => t.id === tabId) ? tabId : defaultTabId;
    activeTabId = resolvedId;
    renderTabButtons();
    renderCustomTabPanel();

    const activeCustom = getActiveCustomTab();
    if (autoOpenPicker) {
      setPickerOpen(Boolean(activeCustom && activeCustom.tiles.length === 0 && !readOnly));
    }
    if (syncUrl) {
      syncUrlParamsDebounced({ tab: activeTabId === defaultTabId ? null : activeTabId });
    }
  };

  // Click delegation on tablist
  tablistEl.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-home-tab]");
    if (!btn) return;
    const nextTabId = btn.getAttribute("data-home-tab") || defaultTabId;
    if (nextTabId !== activeTabId) {
      activateTab(nextTabId);
    }
  });

  // WAI-ARIA keyboard navigation on tablist
  tablistEl.addEventListener("keydown", (ev) => {
    const tabBtns = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
    if (tabBtns.length < 2) return;
    const currentIdx = tabBtns.indexOf(document.activeElement);
    if (currentIdx < 0) return;
    let nextIdx = -1;
    if (ev.key === "ArrowRight") nextIdx = (currentIdx + 1) % tabBtns.length;
    else if (ev.key === "ArrowLeft") nextIdx = (currentIdx - 1 + tabBtns.length) % tabBtns.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = tabBtns.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      const targetBtn = tabBtns[nextIdx];
      targetBtn.focus();
      const nextId = targetBtn.getAttribute("data-home-tab") || defaultTabId;
      activateTab(nextId);
    }
  });

  // Create new custom tab
  newTabBtn?.addEventListener("click", () => {
    if (readOnly || !newTabForm || !newTabInput) return;
    newTabBtn.hidden = true;
    newTabForm.hidden = false;
    newTabInput.value = "";
    newTabInput.focus();
  });

  newTabCancelBtn?.addEventListener("click", closeNewTabForm);

  newTabInput?.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeNewTabForm();
      newTabBtn?.focus();
    }
  });

  newTabForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (readOnly || !newTabInput) return;
    const title = newTabInput.value.trim();
    if (!title) {
      newTabInput.focus();
      return;
    }
    try {
      const res = await fetch(apiUrl(), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, tiles: [] }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.tab) {
        showToast(data?.error || `Unable to create tab "${title}"`);
        return;
      }
      if (Array.isArray(data.tabs)) {
        tabs = data.tabs.map((t) => ({
          id: String(t.id),
          title: String(t.title || t.id),
          tiles: Array.isArray(t.tiles) ? t.tiles.filter((tile) => byId.has(tile.widgetId)) : [],
        }));
      } else {
        tabs.push({ id: String(data.tab.id), title: String(data.tab.title), tiles: [] });
      }
      closeNewTabForm();
      activateTab(String(data.tab.id));
      showToast(`Created tab "${data.tab.title}" — add portlets to customize`);
    } catch {
      showToast("Unable to create custom tab");
    }
  });

  // Rename active custom tab
  renameBtn?.addEventListener("click", () => {
    const tab = getActiveCustomTab();
    if (readOnly || !tab || !renameForm || !renameInput) return;
    if (activeTitleEl) activeTitleEl.hidden = true;
    if (activeMetaEl) activeMetaEl.hidden = true;
    renameForm.hidden = false;
    renameInput.value = tab.title;
    renameInput.focus();
    renameInput.select();
  });

  renameCancelBtn?.addEventListener("click", closeRenameForm);

  renameInput?.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeRenameForm();
    }
  });

  renameForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const tab = getActiveCustomTab();
    if (readOnly || !tab || !renameInput) return;
    const nextTitle = renameInput.value.trim();
    if (!nextTitle) {
      renameInput.focus();
      return;
    }
    tab.title = nextTitle;
    closeRenameForm();
    renderTabButtons();
    if (activeTitleEl) activeTitleEl.textContent = tab.title;
    await persistTab(tab);
    showToast(`Renamed tab to "${tab.title}"`);
  });

  // Delete active custom tab (with 5s Undo)
  deleteTabBtn?.addEventListener("click", async () => {
    const tab = getActiveCustomTab();
    if (readOnly || !tab) return;
    const snapshot = { title: tab.title, tiles: tab.tiles.map((t) => ({ ...t })) };
    try {
      const res = await fetch(apiUrl(`/${encodeURIComponent(tab.id)}`), { method: "DELETE" });
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        showToast(data?.error || `Unable to delete tab "${tab.title}"`);
        return;
      }
      tabs = tabs.filter((t) => t.id !== tab.id);
      activateTab(defaultTabId);
      showToast(`Deleted tab "${snapshot.title}"`, {
        undoLabel: "Undo (5s)",
        durationMs: 5000,
        onUndo: async () => {
          try {
            const recreate = await fetch(apiUrl(), {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(snapshot),
            });
            const recData = await recreate.json().catch(() => null);
            if (recreate.ok && recData?.tab) {
              tabs = Array.isArray(recData.tabs)
                ? recData.tabs.map((t) => ({
                    id: String(t.id),
                    title: String(t.title || t.id),
                    tiles: Array.isArray(t.tiles)
                      ? t.tiles.filter((tile) => byId.has(tile.widgetId))
                      : [],
                  }))
                : [...tabs, recData.tab];
              activateTab(String(recData.tab.id), { autoOpenPicker: false });
              showToast(`Restored tab "${recData.tab.title}"`);
            }
          } catch {
            /* ignore */
          }
        },
      });
    } catch {
      showToast("Unable to delete custom tab");
    }
  });

  // Toggle portlet picker
  togglePickerBtn?.addEventListener("click", () => {
    if (!pickerEl) return;
    setPickerOpen(pickerEl.hidden);
    if (!pickerEl.hidden) pickerFilterInput?.focus();
  });

  pickerCloseBtn?.addEventListener("click", () => setPickerOpen(false));

  // Filter portlets and KPI cards in picker
  pickerFilterInput?.addEventListener("input", () => {
    const q = pickerFilterInput.value.trim().toLowerCase();
    document.querySelectorAll("[data-home-add-widget]").forEach((btn) => {
      const wid = (btn.getAttribute("data-home-add-widget") || "").toLowerCase();
      const label = (btn.getAttribute("data-widget-label") || "").toLowerCase();
      btn.hidden = Boolean(q && !wid.includes(q) && !label.includes(q));
    });
    document.querySelectorAll("[data-home-add-kpi]").forEach((btn) => {
      const kid = (btn.getAttribute("data-home-add-kpi") || "").toLowerCase();
      const label = (btn.getAttribute("data-kpi-label") || "").toLowerCase();
      const cat = (btn.getAttribute("data-kpi-category") || "").toLowerCase();
      btn.hidden = Boolean(q && !kid.includes(q) && !label.includes(q) && !cat.includes(q));
    });
  });

  // Persist inline KPI metric switches from `<portico-kpi-card>` portlets
  customGrid.addEventListener("portico.event.v1.kpi_card_changed", (ev) => {
    if (readOnly) return;
    const tab = getActiveCustomTab();
    const slotEl = ev.target?.closest?.("portico-slot");
    const tileId = slotEl?.getAttribute("tile-id");
    if (!tab || !tileId) return;
    const tile = tab.tiles.find((x) => x.tileId === tileId);
    if (!tile) return;
    let detail = ev.detail;
    if (typeof detail === "string") {
      try {
        detail = JSON.parse(detail);
      } catch {
        detail = null;
      }
    }
    const nextKpiId = String(detail?.kpi_id || "").trim();
    const nextLabel = String(detail?.label || "").trim();
    if (!nextKpiId) return;
    tile.attrs = { ...(tile.attrs || {}), "kpi-id": nextKpiId };
    if (nextLabel) {
      tile.attrs.title = nextLabel;
      slotEl.setAttribute("title", nextLabel);
      const headerTitle = slotEl.querySelector(".portico-slot-title");
      if (headerTitle) headerTitle.textContent = nextLabel;
    }
    persistTab(tab);
  });

  // Hydrate live KPI Card Portlets inside the picker + 1-click Pin buttons on Overview KPI cards
  const hydrateKpiCardPortlets = async () => {
    if (readOnly || !byId.has("kpi-card")) return;
    try {
      const params = new URLSearchParams();
      if (principal) params.set("principal", principal);
      if (tenant) params.set("tenant", tenant);
      const qs = params.toString();
      const res = await fetch(`/api/home/kpis${qs ? `?${qs}` : ""}`, { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      const kpis = Array.isArray(data?.kpis) ? data.kpis : [];
      if (kpis.length === 0) return;

      // 1. Mount KPI Card Portlets section inside `#portico-home-portlet-picker`
      if (pickerEl) {
        let kpiSection = document.getElementById("portico-home-picker-kpis");
        if (!kpiSection) {
          kpiSection = document.createElement("div");
          kpiSection.id = "portico-home-picker-kpis";
          kpiSection.style.cssText =
            "margin-top:12px;padding-top:10px;border-top:1px solid var(--border-subtle,#e2e8f0);display:flex;flex-direction:column;gap:8px;";
          pickerEl.appendChild(kpiSection);
        }
        const buttonsHtml = kpis
          .map(
            (k) => `<button type="button" class="portico-home-picker-item" data-home-add-kpi="${escapeHtml(k.kpi_id)}" data-kpi-label="${escapeHtml(k.label)}" data-kpi-category="${escapeHtml(k.category)}">
              <span class="portico-home-picker-title">${escapeHtml(k.label)}</span>
              <span class="portico-home-picker-meta mono">${escapeHtml(k.category)} · ${escapeHtml(k.value)}</span>
              <span class="portico-home-picker-add">+ Add KPI</span>
            </button>`,
          )
          .join("");
        kpiSection.innerHTML = `
          <div class="portico-home-picker-head-copy">
            <strong>KPI Card Portlets (${kpis.length})</strong>
            <span class="text-muted">Add live Delivery, Governance, DQ, or Compliance KPI cards to this tab.</span>
          </div>
          <div class="portico-home-picker-grid">${buttonsHtml}</div>
        `;
        kpiSection.querySelectorAll("[data-home-add-kpi]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const tab = getActiveCustomTab();
            if (readOnly || !tab) return;
            const kpiId = btn.getAttribute("data-home-add-kpi") || "";
            const label = btn.getAttribute("data-kpi-label") || "KPI Card";
            tab.tiles.push({
              tileId: `ht-kpi-${kpiId}-${Date.now()}`,
              widgetId: "kpi-card",
              channel: "",
              locked: false,
              cols: 4,
              attrs: { "kpi-id": kpiId, title: label },
            });
            renderTabButtons();
            renderCustomTabPanel();
            persistTab(tab);
            showToast(`Added KPI "${label}" to ${tab.title}`);
          });
        });
      }

      // 2. Attach subtle 1-click "+ Workspace" pin button to matching Overview KPI cards
      const byLabel = new Map(kpis.map((k) => [String(k.label || "").trim().toLowerCase(), k]));
      overviewPanel.querySelectorAll(".portico-kpi-card").forEach((cardEl) => {
        if (cardEl.querySelector("[data-pin-kpi-workspace]")) return;
        const labelEl = cardEl.querySelector(".portico-kpi-card-label, .portico-kpi-label");
        const matched = byLabel.get(String(labelEl?.textContent || "").trim().toLowerCase());
        if (!matched) return;
        const pinBtn = document.createElement("button");
        pinBtn.type = "button";
        pinBtn.className = "btn btn-sm";
        pinBtn.setAttribute("data-pin-kpi-workspace", matched.kpi_id);
        pinBtn.style.cssText =
          "position:absolute;top:8px;right:8px;font-size:10px;padding:1px 6px;opacity:0.85;";
        pinBtn.title = `Pin "${matched.label}" KPI card to your Workspace tab`;
        pinBtn.textContent = "+ Tab";
        if (getComputedStyle(cardEl).position === "static") {
          cardEl.style.position = "relative";
        }
        cardEl.appendChild(pinBtn);
        pinBtn.addEventListener("click", async (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          pinBtn.disabled = true;
          try {
            const r = await fetch(apiUrl("/workspace/pin"), {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                widgetId: "kpi-card",
                cols: 4,
                attrs: { "kpi-id": matched.kpi_id, title: matched.label },
              }),
            });
            const d = await r.json().catch(() => null);
            if (!r.ok || d?.ok === false) {
              showToast(d?.error || "Could not pin KPI card");
              return;
            }
            if (Array.isArray(d?.tabs)) {
              tabs = d.tabs.map((t) => ({
                id: String(t.id),
                title: String(t.title || t.id),
                tiles: Array.isArray(t.tiles) ? t.tiles.filter((tile) => byId.has(tile.widgetId)) : [],
              }));
              renderTabButtons();
            }
            showToast(
              d?.already_pinned > 0
                ? `"${matched.label}" is already on your Workspace tab`
                : `Pinned "${matched.label}" KPI card to Workspace tab`,
            );
          } finally {
            pinBtn.disabled = false;
          }
        });
      });
    } catch {
      /* ignore optional KPI hydration errors */
    }
  };
  hydrateKpiCardPortlets();

  // Add entitled portlet to active custom tab
  document.querySelectorAll("[data-home-add-widget]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = getActiveCustomTab();
      if (readOnly || !tab) return;
      const wid = btn.getAttribute("data-home-add-widget");
      const spec = byId.get(wid);
      if (!spec) return;
      const tileChannel = spec.uses_channel === false ? "" : spec.default_channel ?? "default";
      tab.tiles.push({
        tileId: `ht-${wid}-${Date.now()}`,
        widgetId: wid,
        channel: tileChannel,
        locked: false,
        cols: spec.min_cols || 6,
      });
      renderTabButtons();
      renderCustomTabPanel();
      persistTab(tab);
      showToast(`Added "${spec.title}" to ${tab.title}`);
    });
  });

  // Split compare toggle
  splitToggleBtn?.addEventListener("click", () => {
    splitMode = !splitMode;
    splitToggleBtn.classList.toggle("btn-primary", splitMode);
    splitToggleBtn.setAttribute("aria-pressed", String(splitMode));
    renderCustomTabPanel();
    showToast(
      splitMode
        ? "Split-Pane compare enabled for first two portlets"
        : "Returned to Bento Grid layout",
    );
  });

  // Live Cedar entitlement sanitization
  const refreshLiveEntitlements = async () => {
    try {
      const res = await fetch(apiUrl(), { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.tabs)) {
        tabs = data.tabs.map((t) => ({
          id: String(t.id),
          title: String(t.title || t.id),
          tiles: Array.isArray(t.tiles) ? t.tiles.filter((tile) => byId.has(tile.widgetId)) : [],
        }));
        renderTabButtons();
        renderCustomTabPanel();
      }
    } catch {
      /* ignore transient fetch error */
    }
  };
  window.addEventListener("portico.event.v1.policy_reloaded", refreshLiveEntitlements);
  window.addEventListener("portico.event.v1.revocation_changed", refreshLiveEntitlements);

  // Initial activation (respects ?tab=<id> on reload without rewriting URL)
  activateTab(activeTabId, { syncUrl: false });
}
