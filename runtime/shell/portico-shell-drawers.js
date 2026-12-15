import { bus } from "@portico/bus-replay";
import {
  buildApiHeaders,
  buildApiQuery,
  buildPortalHref,
  escapeHtml,
  formatNotificationPushedToast,
  getActivePrincipal,
  getActiveTenant,
  getActiveZoomSlot,
  handleNotificationPushedEvent,
  isFeatureEnabled,
  parseCopilotSseChunk,
  renderSafeMarkdown,
  resolveQuickPeekWidget,
  setMaximized,
  showToast,
  syncUrlParamsDebounced,
  trapFocusKeydown,
} from "./portico-shell-core.js";

export { formatNotificationPushedToast, handleNotificationPushedEvent, parseCopilotSseChunk };

/**
 * Wire topbar principal switcher, OBO kill-switch button, Quick-Peek slide-over drawer,
 * global keyboard shortcuts (Escape, Cmd/Ctrl+K), cross-slot event bus routing,
 * dirty-state unload guard, URL parameter synchronization, and navigation commands.
 */
export function wireShellControls(config = {}) {
  const switcher = document.getElementById("principal-switcher");
  switcher?.addEventListener("change", async () => {
    const nextPrincipal = switcher.value;
    if (document.documentElement.dataset.authSource === "cookie-session") {
      try {
        await fetch("/api/auth/session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ principal: nextPrincipal }),
        });
      } catch {
        /* fallback to query param below */
      }
      const u = new URL(window.location.href);
      u.searchParams.delete("principal");
      window.location.href = u.toString();
      return;
    }
    // Clear any stale HttpOnly portico_session cookie when switching via dev query param.
    try {
      await fetch("/api/auth/session", { method: "DELETE" });
    } catch {
      /* ignore session clear errors in dev mode */
    }
    const u = new URL(window.location.href);
    u.searchParams.set("principal", nextPrincipal);
    window.location.href = u.toString();
  });

  const oboBtn = document.getElementById("obo-revoke-btn");
  oboBtn?.addEventListener("click", async () => {
    const delId = oboBtn.dataset.delegation || config.defaultDelegationId || "";
    if (!delId) return;
    const isRevoked = oboBtn.dataset.revoked === "true";
    const endpoint = isRevoked
      ? `/api/revocations/${encodeURIComponent(delId)}/restore`
      : `/api/revocations/${encodeURIComponent(delId)}`;
    const res = await fetch(endpoint, { method: "POST" });
    if (!res.ok) return;
    const nextRevoked = !isRevoked;
    oboBtn.dataset.revoked = String(nextRevoked);
    oboBtn.textContent = nextRevoked ? "Restore OBO" : "Revoke OBO";
    oboBtn.classList.toggle("is-revoked", nextRevoked);
    const pill = document.getElementById("obo-status-pill");
    if (pill) {
      pill.textContent = nextRevoked ? "OBO REVOKED" : `OBO ACTIVE · ${delId}`;
      pill.className = nextRevoked ? "pill pill-danger" : "pill pill-warning";
    }
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.revocation_changed", {
        detail: { delegation_id: delId, revoked: nextRevoked },
      }),
    );
    showToast(
      nextRevoked ? `Revoked OBO delegation ${delId} (<1ms)` : `Restored OBO delegation ${delId}`,
    );
  });

  document.getElementById("portico-zoom-backdrop")?.addEventListener("click", () => {
    const zoomed = getActiveZoomSlot();
    if (zoomed) setMaximized(zoomed, false);
  });

  const closeDrawer = () => {
    document.getElementById("portico-quick-peek")?.setAttribute("hidden", "");
    document.getElementById("portico-drawer-backdrop")?.setAttribute("hidden", "");
  };
  document.getElementById("portico-drawer-close")?.addEventListener("click", closeDrawer);
  document.getElementById("portico-drawer-close-2")?.addEventListener("click", closeDrawer);
  document.getElementById("portico-drawer-backdrop")?.addEventListener("click", closeDrawer);

  window.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const zoomed = getActiveZoomSlot();
      if (zoomed) setMaximized(zoomed, false);
      closeDrawer();
      window.dispatchEvent(new CustomEvent("portico.cmd.v1.close_search"));
    } else if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      window.dispatchEvent(new CustomEvent("portico.cmd.v1.open_search"));
    }
  });

  window.addEventListener("portico.event.v1.symbol_selected", (ev) => {
    const detail = ev.detail || {};
    const ch = detail.channel || "default";
    if (detail.symbol) {
      bus.publish("portico.event.v1.symbol_selected", detail, {
        channel: ch,
        source: "shell",
      });
      bus.publish("portico.event.v1.symbol_selected", detail, {
        channel: "global",
        source: "shell",
      });
    }
    const bc = document.getElementById("portico-breadcrumb-dynamic");
    if (bc && detail.symbol) bc.textContent = `${detail.symbol} (${detail.venue || "LIVE"})`;
    if (detail.symbol) {
      document.dispatchEvent(
        new CustomEvent("portico.cmd.v1.set_params", { detail: { symbol: detail.symbol } }),
      );
    }
    document.querySelectorAll("portico-iframe-slot").forEach((slot) => {
      const slotCh = slot.getAttribute("channel") || "default";
      if (slotCh === ch) {
        slot.querySelector("iframe")?.contentWindow?.postMessage(
          { topic: "portico.event.v1.symbol_selected", detail },
          window.location.origin,
        );
      }
    });
  });

  document.addEventListener("portico.cmd.v1.request_access", async (ev) => {
    const detail = ev.detail || {};
    const res = await fetch("/mfe/access_requests/api/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(detail),
    });
    if (res.ok) {
      const data = await res.json();
      showToast(`Submitted ${data.id} for ${detail.action}`);
      window.dispatchEvent(
        new CustomEvent("portico.event.v1.access_requests_updated", { detail: data }),
      );
    }
  });

  let quickPeekItem = null;
  const dirtySources = new Set();

  window.addEventListener("beforeunload", (ev) => {
    if (dirtySources.size > 0) {
      ev.preventDefault();
      ev.returnValue = "";
    }
  });

  document.addEventListener("portico.event.v1.dirty_state", (ev) => {
    const d = ev.detail || {};
    const source = String(d.source || "widget");
    if (d.dirty) dirtySources.add(source);
    else dirtySources.delete(source);
  });

  document.addEventListener("portico.cmd.v1.set_params", (ev) => {
    const d = ev.detail || {};
    const ns = typeof d.namespace === "string" && d.namespace.length > 0 ? d.namespace : "";
    const entries =
      d.params && typeof d.params === "object" && !Array.isArray(d.params)
        ? Object.entries(d.params)
        : Object.entries(d).filter(([k]) => k !== "namespace" && k !== "channel");
    const updates = {};
    for (const [rawKey, v] of entries) {
      if (v !== null && typeof v === "object") continue;
      const key = ns && rawKey !== "symbol" ? `${ns}.${rawKey}` : rawKey;
      updates[key] = v;
    }
    syncUrlParamsDebounced(updates, 80);
  });

  document.addEventListener("portico.cmd.v1.quick_peek", (ev) => {
    const d = ev.detail || {};
    quickPeekItem = d;
    const principal = getActivePrincipal(config);
    const set = (id, val) => {
      const n = document.getElementById(id);
      if (n) n.textContent = val || "";
    };
    set("portico-drawer-type", `${d.entity_type || "ENTITY"} · ${d.classification || ""}`);
    set("portico-drawer-title", d.title || d.id);
    set("portico-drawer-summary", d.summary || "");
    const meta = document.getElementById("portico-drawer-meta");
    if (meta) {
      const uiDebug = document.documentElement?.dataset?.portalUiDebug === "true";
      meta.textContent = uiDebug
        ? `ID: ${d.id || ""} · Hybrid RRF Score: ${d.rrf_score || ""} · Principal: ${principal}`
        : `ID: ${d.id || ""} · Principal: ${principal}`;
    }
    const link = document.getElementById("portico-drawer-deeplink");
    if (link && d.route) {
      const sep = d.route.includes("?") ? "&" : "?";
      link.setAttribute(
        "href",
        principal ? `${d.route}${sep}principal=${encodeURIComponent(principal)}` : d.route,
      );
    }
    document.getElementById("portico-quick-peek")?.removeAttribute("hidden");
    document.getElementById("portico-drawer-backdrop")?.removeAttribute("hidden");
  });

  document.getElementById("portico-drawer-pin")?.addEventListener("click", async (ev) => {
    const pinBtn = ev.currentTarget;
    if (document.documentElement?.dataset?.readOnly === "true") {
      showToast("Read-only impersonation: pinning portlets is blocked");
      return;
    }
    const widgetId = resolveQuickPeekWidget(quickPeekItem, config);
    if (!widgetId) {
      showToast("No target widget configured for pinning this item");
      return;
    }
    const channel = quickPeekItem?.entity_type === "access_request" ? "" : "default";
    if (pinBtn instanceof HTMLButtonElement) pinBtn.disabled = true;
    try {
      const qs = buildApiQuery(config);
      const res = await fetch(`/api/home/tabs/workspace/pin${qs}`, {
        method: "POST",
        headers: buildApiHeaders(config, { "Content-Type": "application/json" }),
        body: JSON.stringify({ widget_id: widgetId, channel }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        showToast(data?.error || `Unable to pin ${widgetId} (HTTP ${res.status})`);
        return;
      }
      showToast(`Pinned ${widgetId} to Home → Workspace tab — opening…`);
      window.location.href =
        data?.home_tab_href || buildPortalHref("/home", config, { tab: "workspace" });
    } catch (err) {
      showToast(`Unable to pin ${widgetId}: ${String(err?.message ?? err)}`);
    } finally {
      if (pinBtn instanceof HTMLButtonElement) pinBtn.disabled = false;
    }
  });

  document.addEventListener("portico.cmd.v1.navigate", (ev) => {
    const d = ev.detail || {};
    if (!d.route) return;
    if (dirtySources.size > 0 && !window.confirm("You have unsaved changes. Leave this screen?")) {
      return;
    }
    const principal = d.principal || getActivePrincipal(config);
    if (!principal) {
      window.location.href = d.route;
      return;
    }
    const sep = d.route.includes("?") ? "&" : "?";
    window.location.href = `${d.route}${sep}principal=${encodeURIComponent(principal)}`;
  });

  document.addEventListener("portico.event.v1.audit_updated", (ev) => {
    document.querySelectorAll('[data-badge-topic="portico.event.v1.audit_updated"]').forEach((el) => {
      const current = Number.parseInt(el.textContent || "0", 10);
      el.textContent = String((Number.isNaN(current) ? 0 : current) + 1);
    });
    showToast(ev.detail?.message || "Audit ledger updated");
  });

  document.addEventListener("portico.cmd.v1.export_trades", (ev) => {
    const d = ev.detail || {};
    const dataset = d.dataset || config.defaultExportDataset || "dataset";
    showToast(`Exported ${dataset} (${d.symbol || "ALL"}) via signed capability`);
  });
}

const MAX_PERSISTED_READ_NOTIF_IDS = 120;
const MAX_QUERY_READ_NOTIF_IDS = 60;
const MAX_CLIENT_NOTIF_ITEMS = 60;
const DEV_SLOT_REFRESH_FAST_MS = 350;
const DEV_SLOT_REFRESH_SETTLE_MS = 950;

/**
 * Wire Unified Notification Center (`#portico-notif-list`, `#portico-notif-badge`, `#btn-notif-mark-all`)
 * with category tabs, local read-state persistence, and live SSE ingestion.
 */
export function wireNotificationCenter(config = {}) {
  const badge = document.getElementById("portico-notif-badge") || document.getElementById("notif-badge");
  const listEl = document.getElementById("portico-notif-list");
  const popoverEl = document.getElementById("portico-notif-popover");
  const markAllBtn = document.getElementById("btn-notif-mark-all");
  if (!listEl) return;

  const principal = getActivePrincipal(config);
  const tenant = getActiveTenant(config);
  const READ_KEY = `portico.notif.read.v1.${tenant || "production"}.${principal || "default"}`;
  let activeTab = "all";
  let items = [];
  let readIds = new Set();
  let refreshTimer = null;
  let inFlight = false;
  let queuedRefresh = false;

  try {
    const saved = JSON.parse(localStorage.getItem(READ_KEY) || "[]");
    if (Array.isArray(saved)) readIds = new Set(saved);
  } catch {
    readIds = new Set();
  }

  const persistRead = () => {
    try {
      localStorage.setItem(
        READ_KEY,
        JSON.stringify(Array.from(readIds).slice(-MAX_PERSISTED_READ_NOTIF_IDS)),
      );
    } catch {
      /* ignore */
    }
  };

  const tabButtons = Array.from(document.querySelectorAll("[data-notif-tab]"));
  for (const btn of tabButtons) {
    if (!btn.dataset.baseLabel) {
      btn.dataset.baseLabel = (btn.textContent || "").trim();
    }
  }

  const updateTabCounts = () => {
    const unreadItems = items.filter((it) => !readIds.has(it.id));
    for (const btn of tabButtons) {
      const tabCat = btn.getAttribute("data-notif-tab") || "all";
      const baseLabel = btn.dataset.baseLabel || btn.textContent || "";
      const count =
        tabCat === "all"
          ? unreadItems.length
          : unreadItems.filter((it) => String(it.category || "") === tabCat).length;
      btn.textContent = count > 0 ? `${baseLabel} (${count})` : baseLabel;
    }
  };

  const renderFallbackList = () => {
    const visible =
      activeTab === "all"
        ? items
        : items.filter((it) => String(it.category || "") === activeTab);
    if (visible.length === 0) {
      listEl.innerHTML =
        '<div class="text-muted" style="font-size:12px;padding:8px 2px;">No notifications in this category.</div>';
      return;
    }
    listEl.innerHTML = visible
      .map((it) => {
        const unread = !readIds.has(it.id);
        const rawRoute = String(it.route || config.defaultRoute || "/");
        const href = buildPortalHref(rawRoute, principal, tenant);
        return `<div class="portico-notif-item${unread ? " is-unread" : ""}" data-notif-id="${escapeHtml(it.id)}">
          <div class="w-row" style="gap:6px;align-items:flex-start;">
            <strong style="font-size:12.5px;">${escapeHtml(it.title || "Notification")}</strong>
            <span class="pill mono" style="font-size:10px;">${escapeHtml(it.category || "info")}</span>
          </div>
          <div class="text-muted" style="font-size:11.5px;margin-top:2px;">${escapeHtml(it.body || "")}</div>
          <div class="w-inline" style="gap:6px;margin-top:6px;">
            <a class="btn btn-sm" href="${escapeHtml(href)}" data-notif-open="${escapeHtml(it.id)}">Open</a>
            ${unread ? `<button type="button" class="btn btn-sm" data-notif-read="${escapeHtml(it.id)}">Mark read</button>` : ""}
          </div>
        </div>`;
      })
      .join("");
  };

  const render = () => {
    const unreadCount = items.filter((it) => !readIds.has(it.id)).length;
    if (badge) {
      badge.textContent = String(unreadCount);
      badge.dataset.count = String(unreadCount);
    }
    updateTabCounts();
    if (window.porticoHypermedia?.morphUrl) {
      const qs = new URLSearchParams();
      if (principal) qs.set("principal", principal);
      if (tenant) qs.set("tenant", tenant);
      if (activeTab && activeTab !== "all") qs.set("category", activeTab);
      if (readIds.size > 0) {
        qs.set("read_ids", Array.from(readIds).slice(-MAX_QUERY_READ_NOTIF_IDS).join(","));
      }
      window.porticoHypermedia
        .morphUrl(`/api/notifications/fragments/list?${qs.toString()}`, "#portico-notif-list")
        .catch(() => renderFallbackList());
    } else {
      renderFallbackList();
    }
  };

  const syncWorkflowBadges = (openTasks) => {
    if (typeof openTasks !== "number" || Number.isNaN(openTasks)) return;
    document
      .querySelectorAll(
        '[data-badge-topic="portico.event.v1.workflow_updated"], [data-workflow-open-count], [data-nav-id="workflows"] .portico-nav-badge, [data-nav-id="workflows"] .side-nav-badge',
      )
      .forEach((el) => {
        el.textContent = String(openTasks);
      });
  };

  const refresh = async () => {
    if (inFlight) {
      queuedRefresh = true;
      return;
    }
    inFlight = true;
    try {
      const qs = new URLSearchParams();
      if (principal) qs.set("principal", principal);
      if (tenant) qs.set("tenant", tenant);
      const qStr = qs.toString() ? `?${qs.toString()}` : "";
      const res = await fetch(`/api/notifications${qStr}`, {
        cache: "no-store",
        headers: buildApiHeaders(config),
      });
      if (!res.ok) return;
      const d = await res.json();
      if (typeof d.open_workflow_tasks === "number") {
        syncWorkflowBadges(d.open_workflow_tasks);
      }
      if (Array.isArray(d.notifications)) {
        items = d.notifications;
        render();
      }
    } catch {
      /* ignore */
    } finally {
      inFlight = false;
      if (queuedRefresh) {
        queuedRefresh = false;
        void refresh();
      }
    }
  };

  const scheduleRefresh = (delayMs = 150) => {
    if (refreshTimer) window.clearTimeout(refreshTimer);
    refreshTimer = window.setTimeout(() => {
      refreshTimer = null;
      void refresh();
    }, delayMs);
  };

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeTab = btn.getAttribute("data-notif-tab") || "all";
      tabButtons.forEach((b) => {
        b.classList.toggle("btn-primary", b === btn);
      });
      render();
    });
  });

  markAllBtn?.addEventListener("click", () => {
    for (const it of items) readIds.add(it.id);
    persistRead();
    render();
    showToast("Marked all notifications read");
  });

  listEl.addEventListener("click", (ev) => {
    const readBtn = ev.target?.closest?.("[data-notif-read], [data-notif-open]");
    if (!readBtn) return;
    const id = readBtn.getAttribute("data-notif-read") || readBtn.getAttribute("data-notif-open");
    if (id) {
      readIds.add(id);
      persistRead();
      render();
    }
  });

  window.addEventListener("portico.event.v1.policy_reloaded", () => {
    scheduleRefresh(100);
  });

  window.addEventListener("portico.event.v1.revocation_changed", () => {
    scheduleRefresh(100);
  });

  window.addEventListener("portico.event.v1.notification_pushed", (ev) => {
    const d = ev.detail && typeof ev.detail === "object" ? ev.detail : {};
    d.__handledByCenter = true;
    const id = String(d.id || "");
    if (id) readIds.delete(id);
    scheduleRefresh(80);
  });

  // Live refresh whenever any workflow task or governance/portal action fires locally or over SSE.
  for (const topic of [
    "portico.event.v1.workflow_updated",
    "portico.event.v1.workflow_started",
    "portico.event.v1.workflow_task_submitted",
    "portico.event.v1.catalog_asset_registered",
    "portico.event.v1.semantic_bundle_proposed",
    "portico.event.v1.domain_promoted",
    "portico.event.v1.notifications_refresh",
  ]) {
    window.addEventListener(topic, () => {
      scheduleRefresh(120);
    });
  }

  document.getElementById("btn-notifications-toggle")?.addEventListener("click", () => {
    void refresh();
  });

  popoverEl?.addEventListener("toggle", (ev) => {
    if (ev?.newState === "open") {
      void refresh();
    }
  });

  window.addEventListener("focus", () => {
    scheduleRefresh(200);
  });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      scheduleRefresh(200);
    }
  });

  // Lightweight background sync while tab is visible (keeps multi-replica deployments live).
  window.setInterval(() => {
    if (document.visibilityState === "visible") {
      void refresh();
    }
  }, 15_000);

  void refresh();
}

/**
 * Wire Contextual AI Copilot Sidecar Drawer (`#portico-copilot-drawer`) with live SSE streaming
 * (`POST /api/copilot/chat/stream`), Valkey session history hydration & clear (`GET`/`DELETE /api/copilot/history`),
 * MCP JSON-RPC quick actions, inline HITL approval flow, focus trap, and `Cmd/Ctrl+Shift+K` shortcut.
 */
export function wireContextualCopilot(config = {}) {
  const drawer = document.getElementById("portico-copilot-drawer");
  const toggleBtn = document.getElementById("btn-copilot-toggle");
  const closeBtn = document.getElementById("portico-copilot-close");
  const clearBtn = document.getElementById("portico-copilot-clear-btn");
  const msgsEl = document.getElementById("portico-copilot-messages");
  const form = document.getElementById("portico-copilot-form");
  const input = document.getElementById("portico-copilot-input");
  const ctxSymbolEl = document.getElementById("copilot-ctx-symbol");
  if (!drawer || !msgsEl) return;

  const principal = getActivePrincipal(config);
  const tenantId = getActiveTenant(config);
  const ctxRouteEl = document.getElementById("copilot-ctx-route");
  const getCurrentPath = () =>
    window.location.pathname || document.documentElement.dataset.activePath || "/";
  const getActiveEntity = () => {
    const segs = getCurrentPath()
      .split("/")
      .map((s) => s.trim())
      .filter(Boolean);
    return segs.length >= 2 ? decodeURIComponent(segs.slice(1).join("/")) : undefined;
  };
  const getActivePageTitle = () => {
    const h1 = document.querySelector("main h1, .portico-persona-hero-title, h1");
    const text = h1?.textContent?.trim();
    return text ? text.slice(0, 140) : undefined;
  };
  const devDefaults = config.devHarnessDefaults || {};
  const queryTool = devDefaults.mcpTool || "query_paged";
  const exportTool = devDefaults.mcpExportTool || "export";
  const initialQuerySymbol = new URLSearchParams(window.location.search).get("symbol")?.trim() || "";
  let activeSymbol = initialQuerySymbol && initialQuerySymbol.toUpperCase() !== "ALL" ? initialQuerySymbol : "";
  let hydratedKey = null;

  if (ctxRouteEl) ctxRouteEl.textContent = `route: ${getCurrentPath()}`;

  const initialWelcomeHtml = msgsEl.innerHTML;

  const buildCopilotQuery = () => {
    const params = new URLSearchParams();
    if (principal) params.set("principal", principal);
    if (tenantId) params.set("tenant", tenantId);
    const qs = params.toString();
    return qs ? `?${qs}` : "";
  };

  const withPrincipalQuery = (rawHref) => {
    if (typeof rawHref !== "string" || !rawHref.startsWith("/")) return "";
    if (!principal || /[?&]principal=/.test(rawHref)) return rawHref;
    const sep = rawHref.includes("?") ? "&" : "?";
    return `${rawHref}${sep}principal=${encodeURIComponent(principal)}`;
  };

  const updateSymbolChip = (sym) => {
    const clean = typeof sym === "string" ? sym.trim() : "";
    activeSymbol = clean && clean.toUpperCase() !== "ALL" ? clean : "";
    if (ctxSymbolEl) {
      if (activeSymbol) {
        ctxSymbolEl.textContent = `symbol: ${activeSymbol}`;
        ctxSymbolEl.hidden = false;
      } else {
        ctxSymbolEl.textContent = "";
        ctxSymbolEl.hidden = true;
      }
    }
  };
  updateSymbolChip(activeSymbol);

  bus.subscribe(
    "portico.event.v1.symbol_selected",
    (ev) => {
      if (ev?.payload?.symbol) updateSymbolChip(ev.payload.symbol);
    },
    { channel: "global", replay: false },
  );

  const appendMsg = (html, isUser = false) => {
    const node = document.createElement("div");
    node.className = `portico-copilot-msg${isUser ? " is-user" : ""}`;
    node.innerHTML = html;
    msgsEl.appendChild(node);
    msgsEl.scrollTop = msgsEl.scrollHeight;
    return node;
  };

  const invokeMcp = async (toolName, args, humanApproval = false) => {
    const rpcPayload = {
      jsonrpc: "2.0",
      id: Date.now(),
      method: "tools/call",
      params: {
        name: toolName,
        arguments: args,
        human_approval: humanApproval,
        has_human_approval: humanApproval,
      },
    };
    const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
    const res = await fetch(`/api/mcp${qs}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(rpcPayload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) {
      const errCode =
        data.error_code ||
        data.error?.data?.portico_code ||
        data.error?.data?.code ||
        data.error?.code ||
        `HTTP_${res.status}`;
      const errMsg = data.reason || data.error?.message || "MCP call blocked";
      const isHitl =
        String(errCode) === "-32001" ||
        /human[- ]in[- ]the[- ]loop|HUMAN_APPROVAL/i.test(`${errCode} ${errMsg}`);
      const card = appendMsg(
        `<div class="w-inline"><span class="pill pill-warning mono">${escapeHtml(errCode)}</span><strong>${escapeHtml(toolName)}</strong></div>
         <div>${escapeHtml(errMsg)}</div>
         ${
           isHitl
             ? `<div class="w-inline" style="margin-top:4px;"><button type="button" class="btn btn-sm btn-primary" data-copilot-hitl-approve="true">Approve HITL &amp; Re-run</button></div>`
             : ""
         }`,
      );
      if (isHitl) {
        card.querySelector("[data-copilot-hitl-approve]")?.addEventListener("click", (e) => {
          e.currentTarget.disabled = true;
          invokeMcp(toolName, args, true);
        });
      }
      return;
    }
    const resultObj = data.result || data;
    const structured = resultObj?.structuredContent;
    if (toolName === "workflows.list_tasks" && structured && Array.isArray(structured.tasks)) {
      const tasks = structured.tasks;
      const rows = tasks
        .slice(0, 6)
        .map((t) => {
          const badge = t.status === "escalated" ? "pill-danger" : "pill-primary";
          return `<div class="w-row" style="gap:6px;font-size:11.5px;padding:4px 0;border-top:1px solid var(--border-subtle);">
            <span class="pill ${badge} mono" style="font-size:10px;">${escapeHtml(t.status || "open")}</span>
            <span style="flex:1;min-width:0;"><strong>${escapeHtml(t.title || t.task_id)}</strong></span>
            <button type="button" class="btn btn-sm" data-open-workflow-task="${escapeHtml(t.task_id)}">Open</button>
          </div>`;
        })
        .join("");
      appendMsg(
        `<div class="w-inline"><span class="pill pill-success mono">MCP ALLOW</span><strong>${escapeHtml(toolName)}</strong><span class="pill mono">${escapeHtml(structured.open_count ?? tasks.length)} open · ${escapeHtml(structured.escalated_count ?? 0)} escalated</span></div>
         ${rows || `<div class="text-muted" style="font-size:11.5px;">No open workflow tasks assigned.</div>`}`,
      );
      return;
    }
    const summary = JSON.stringify(structured || resultObj, null, 2).slice(0, 720);
    appendMsg(
      `<div class="w-inline"><span class="pill pill-success mono">MCP ALLOW</span><strong>${escapeHtml(toolName)}</strong>${humanApproval ? `<span class="pill pill-accent mono">HITL APPROVED</span>` : ""}</div>
       <pre class="mono" style="margin:0;font-size:11px;white-space:pre-wrap;word-break:break-word;max-height:200px;overflow:auto;">${escapeHtml(summary)}</pre>`,
    );
  };

  const resolveEffectiveSymbol = () =>
    activeSymbol || config.defaultSymbol || "ALL";

  const formatStepTracePill = (step) => {
    const status = String(step?.status || step?.decision || "allow").toLowerCase();
    const auditSuffix = step?.audit_sequence ? ` · Audit #${step.audit_sequence}` : "";
    if (status === "hitl_required" || step?.hitl_required) {
      return `<span class="pill pill-warning mono" data-copilot-step="${escapeHtml(step.step)}" style="font-size:10px;">${escapeHtml(step.step)}. ${escapeHtml(step.tool)} · HITL_REQUIRED${escapeHtml(auditSuffix)}</span>`;
    }
    if (status === "denied" || status === "deny") {
      return `<span class="pill pill-danger mono" data-copilot-step="${escapeHtml(step.step)}" style="font-size:10px;">${escapeHtml(step.step)}. ${escapeHtml(step.tool)} · DENY${escapeHtml(auditSuffix)}</span>`;
    }
    return `<span class="pill pill-success mono" data-copilot-step="${escapeHtml(step.step)}" style="font-size:10px;">${escapeHtml(step.step)}. ${escapeHtml(step.tool)} · ALLOW${escapeHtml(auditSuffix)}</span>`;
  };

  const buildLinksHtml = (links) => {
    if (!Array.isArray(links) || links.length === 0) return "";
    return links
      .map((link) => {
        const href = withPrincipalQuery(link?.href || "");
        if (!href) return "";
        const isDebugLink = href.startsWith("/agents?tab=traces");
        const cls = isDebugLink ? "btn btn-sm portico-ui-debug" : "btn btn-sm";
        return `<a class="${cls}" href="${escapeHtml(href)}">${escapeHtml(link.label || href)}</a>`;
      })
      .filter(Boolean)
      .join("");
  };

  const formatHitlSummaryHtml = (pending) => {
    const tool = String(pending?.tool || pending?.tool_name || "");
    const args = pending?.arguments && typeof pending.arguments === "object" ? pending.arguments : {};
    if (tool === "workflows.start") {
      const defId = args.def_id || args.definition_id || "workflow";
      const vals = args.values && typeof args.values === "object" ? args.values : {};
      const detailPairs = Object.entries(vals)
        .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
        .slice(0, 6)
        .map(
          ([k, v]) =>
            `<div style="font-size:11.5px;"><span class="text-muted">${escapeHtml(k)}:</span> ${escapeHtml(typeof v === "object" ? JSON.stringify(v) : String(v))}</div>`,
        )
        .join("");
      return `<div style="font-size:12px;font-weight:600;">Confirm launching workflow <code class="portico-md-code mono">${escapeHtml(defId)}</code></div>
        ${detailPairs}
        <div class="text-muted portico-ui-debug" style="font-size:11px;">${escapeHtml(pending.reason || "")}</div>`;
    }
    return `<div style="font-size:12px;">${escapeHtml(
      pending.reason || `Please confirm executing ${tool || "this action"}.`,
    )}</div>`;
  };

  const attachHitlApproval = (container, pending, originalMessage) => {
    if (!container || !pending || typeof pending !== "object") return;
    container.innerHTML = `${formatHitlSummaryHtml(pending)}
      <div class="w-inline" style="gap:6px;margin-top:4px;">
        <button type="button" class="btn btn-sm btn-primary" data-copilot-chat-hitl="true">Confirm &amp; Execute</button>
        ${pending.run_id ? `<button type="button" class="btn btn-sm" data-envoy-hitl-reject="true">Cancel</button>` : ""}
      </div>`;
    container.hidden = false;
    container.querySelector("[data-copilot-chat-hitl]")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Executing…";
      if (pending.run_id) {
        const res = await fetch(
          `/api/agent/runs/${encodeURIComponent(pending.run_id)}/decision${buildCopilotQuery()}`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ decision: "approved" }),
          },
        );
        const data = await res.json().catch(() => ({}));
        if (!res.ok || data.ok === false) {
          btn.textContent = "Failed";
          renderBlockedCard(res.status, data);
        } else {
          btn.textContent = "Confirmed";
          const rejectBtn = container.querySelector("[data-envoy-hitl-reject]");
          if (rejectBtn) rejectBtn.hidden = true;
          renderCompletedAssistantCard(
            {
              ...data,
              planner_mode:
                data.planner_mode ||
                `${data.run?.provider_mode || "envoy"} · ${data.run?.model_id || ""}`,
              answer: data.answer || data.run?.answer || "Confirmed and completed.",
              links: Array.isArray(data.links) ? data.links : data.deep_links || [],
              hitl_pending: data.hitl_pending || null,
            },
            originalMessage,
            { hasHumanApproval: true },
          );
        }
        return;
      }
      sendCopilotChat(originalMessage, {
        hasHumanApproval: true,
        approvedTool: pending.tool,
        approvedArgs: pending.arguments ?? {},
      });
    });
    container.querySelector("[data-envoy-hitl-reject]")?.addEventListener("click", async (e) => {
      e.currentTarget.disabled = true;
      if (!pending.run_id) return;
      await fetch(
        `/api/agent/runs/${encodeURIComponent(pending.run_id)}/decision${buildCopilotQuery()}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: "rejected" }),
        },
      );
      showToast("Cancelled action");
    });
  };

  const renderCompletedAssistantCard = (data, originalMessage, options = {}) => {
    const plannerMode = data.planner_mode || "deterministic-multi-tool";
    const steps = Array.isArray(data.steps) ? data.steps : [];
    const links = Array.isArray(data.links)
      ? data.links
      : Array.isArray(data.deep_links)
        ? data.deep_links
        : [];
    const pending =
      data.hitl_pending && typeof data.hitl_pending === "object" ? data.hitl_pending : null;

    const traceHtml = steps.length
      ? `<div class="portico-copilot-traces portico-ui-debug w-inline">${steps.map(formatStepTracePill).join("")}</div>`
      : "";
    const linksMarkup = buildLinksHtml(links);
    const linksHtml = linksMarkup
      ? `<div class="portico-copilot-links w-inline">${linksMarkup}</div>`
      : "";

    const isAwaitingHitl = Boolean(pending);
    const createdEffects = Array.isArray(data.side_effects) ? data.side_effects : [];
    const createdSummary = createdEffects.length
      ? `Completed: ${createdEffects.map((e) => `**${e.label}**`).join(", ")}.\n\n`
      : "";
    const displayAnswer = isAwaitingHitl
      ? `${createdSummary}Please review and confirm the next action below so I can proceed.`
      : data.answer || data.message || "Completed.";

    const card = appendMsg(
      `<div class="w-inline" style="flex-wrap:wrap;gap:6px;align-items:center;">
         <span class="portico-envoy-sender">Envoy</span>
         ${options.historyBadge ? `<span class="pill mono portico-ui-debug" style="font-size:10px;">SESSION HISTORY</span>` : ""}
         <span class="pill pill-info mono portico-ui-debug" style="font-size:10px;">${escapeHtml(plannerMode)}</span>
         ${options.hasHumanApproval ? `<span class="pill pill-accent mono" style="font-size:10px;">Confirmed</span>` : ""}
       </div>
       ${traceHtml}
       <div class="portico-copilot-answer">${renderSafeMarkdown(displayAnswer)}</div>
       ${linksHtml}
       <div class="portico-copilot-hitl w-stack" data-copilot-hitl="true" hidden></div>`,
    );

    if (pending) {
      attachHitlApproval(card.querySelector("[data-copilot-hitl]"), pending, originalMessage);
    }
    return card;
  };

  const renderBlockedCard = (resStatus, data) => {
    const errCode = data.error_code || `HTTP_${resStatus}`;
    const errReason = data.reason || data.error || "Envoy request blocked.";
    const sevCls =
      resStatus === 403 || errCode === "ERR_OBO_REVOKED" ? "pill-danger" : "pill-warning";
    appendMsg(
      `<div class="w-inline"><span class="pill ${sevCls} mono">${escapeHtml(errCode)}</span><strong>Envoy Blocked</strong></div>
       <div style="margin-top:4px;font-size:12px;">${escapeHtml(errReason)}</div>`,
    );
  };

  const sendCopilotChatJsonFallback = async (message, payload, options = {}) => {
    const qs = buildCopilotQuery();
    let res;
    let data = {};
    try {
      res = await fetch(`/api/agent/chat${qs}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      data = await res.json().catch(() => ({}));
    } catch {
      appendMsg(
        `<div class="w-inline"><span class="pill pill-danger mono">NETWORK_ERROR</span><strong>Envoy Chat</strong></div>
         <div class="text-muted" style="font-size:12px;">Unable to reach <code>/api/agent/chat</code>.</div>`,
      );
      return;
    }

    if (!res.ok || data.ok === false) {
      renderBlockedCard(res.status, data);
      return;
    }
    renderCompletedAssistantCard(data, message, options);
  };

  const sendCopilotChat = async (message, options = {}) => {
    const qs = buildCopilotQuery();
    const currentPath = getCurrentPath();
    const payload = {
      message,
      active_path: currentPath,
      active_entity: getActiveEntity(),
      page_title: getActivePageTitle(),
      active_symbol: activeSymbol || undefined,
      principal: principal || undefined,
      tenant: tenantId || undefined,
      has_human_approval: Boolean(options.hasHumanApproval),
      hitl_confirmed: Boolean(options.hasHumanApproval),
    };
    if (options.approvedTool) {
      payload.approved_tool = options.approvedTool;
      payload.approved_args = options.approvedArgs ?? {};
    }

    let res;
    try {
      res = await fetch(`/api/agent/chat/stream${qs}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
        },
        body: JSON.stringify(payload),
      });
    } catch {
      await sendCopilotChatJsonFallback(message, payload, options);
      return;
    }

    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      renderBlockedCard(res.status, data);
      return;
    }

    const contentType = res.headers?.get?.("content-type") || "";
    if (!contentType.includes("text/event-stream") || typeof res.body?.getReader !== "function") {
      if (contentType.includes("application/json")) {
        const data = await res.json().catch(() => ({}));
        if (data.ok === false) {
          renderBlockedCard(res.status, data);
        } else {
          renderCompletedAssistantCard(data, message, options);
        }
        return;
      }
      await sendCopilotChatJsonFallback(message, payload, options);
      return;
    }

    const card = appendMsg(
      `<div class="w-inline" style="flex-wrap:wrap;gap:6px;align-items:center;">
         <span class="portico-envoy-sender">Envoy</span>
         <span class="text-muted" data-envoy-working="true" style="font-size:11px;">Working…</span>
         <span class="pill pill-accent mono portico-copilot-live-badge portico-ui-debug" data-copilot-stream-badge="true">LIVE STREAM</span>
         <span class="pill pill-info mono portico-ui-debug" data-copilot-planner-badge="true" style="font-size:10px;">planning…</span>
         ${options.hasHumanApproval ? `<span class="pill pill-accent mono" style="font-size:10px;">Approved</span>` : ""}
       </div>
       <div class="portico-copilot-traces portico-ui-debug w-inline" data-copilot-traces="true"></div>
       <div class="portico-copilot-answer" data-copilot-answer="true"></div>
       <div class="portico-copilot-links w-inline" data-copilot-links="true" hidden></div>
       <div class="portico-copilot-hitl w-stack" data-copilot-hitl="true" hidden></div>`,
    );

    const workingEl = card.querySelector("[data-envoy-working]");
    const streamBadgeEl = card.querySelector("[data-copilot-stream-badge]");
    const plannerBadgeEl = card.querySelector("[data-copilot-planner-badge]");
    const tracesEl = card.querySelector("[data-copilot-traces]");
    const answerEl = card.querySelector("[data-copilot-answer]");
    const linksEl = card.querySelector("[data-copilot-links]");
    const hitlEl = card.querySelector("[data-copilot-hitl]");

    const stepPills = new Map();
    let receivedDone = false;
    let streamedMarkdown = "";

    const handleSseEvent = ({ event, data }) => {
      if (!data || typeof data !== "object") return;
      if (event === "session") {
        if (plannerBadgeEl && data.planner_mode) {
          plannerBadgeEl.textContent = String(data.planner_mode);
        }
      } else if (event === "tool_start") {
        const stepKey = String(data.step ?? stepPills.size + 1);
        const pill = document.createElement("span");
        pill.className = "pill pill-warning mono portico-copilot-trace-pending";
        pill.dataset.copilotStep = stepKey;
        pill.style.fontSize = "10px";
        pill.textContent = `${stepKey}. ${data.tool || "tool"} · RUNNING…`;
        tracesEl?.appendChild(pill);
        stepPills.set(stepKey, pill);
        msgsEl.scrollTop = msgsEl.scrollHeight;
      } else if (event === "tool_result") {
        const stepKey = String(data.step ?? "");
        const decision = String(data.decision || data.status || "allow").toLowerCase();
        const auditSuffix = data.audit_sequence ? ` · Audit #${data.audit_sequence}` : "";
        let cls = "pill pill-success mono";
        let label = "ALLOW";
        if (data.hitl_required || decision === "hitl_required") {
          cls = "pill pill-warning mono";
          label = "HITL_REQUIRED";
        } else if (decision === "deny" || decision === "denied") {
          cls = "pill pill-danger mono";
          label = "DENY";
        }
        let pill = stepPills.get(stepKey);
        if (!pill) {
          pill = document.createElement("span");
          pill.dataset.copilotStep = stepKey;
          pill.style.fontSize = "10px";
          tracesEl?.appendChild(pill);
          stepPills.set(stepKey, pill);
        }
        pill.className = cls;
        pill.textContent = `${stepKey}. ${data.tool || "tool"} · ${label}${auditSuffix}`;
        msgsEl.scrollTop = msgsEl.scrollHeight;
      } else if (event === "token") {
        const piece = typeof data.delta === "string" ? data.delta : typeof data.text === "string" ? data.text : "";
        if (answerEl && piece) {
          streamedMarkdown += piece;
          answerEl.innerHTML = renderSafeMarkdown(streamedMarkdown);
          msgsEl.scrollTop = msgsEl.scrollHeight;
        }
      } else if (event === "hitl_paused") {
        if (workingEl) workingEl.hidden = true;
        if (hitlEl && data.pending) {
          attachHitlApproval(hitlEl, { ...data.pending, run_id: data.run_id }, message);
        }
      } else if (event === "error") {
        if (workingEl) workingEl.hidden = true;
        if (streamBadgeEl) {
          streamBadgeEl.textContent = "ERROR";
          streamBadgeEl.className = "pill pill-danger mono portico-ui-debug";
        }
        if (answerEl) {
          answerEl.innerHTML = renderSafeMarkdown(data.reason || "Envoy execution failed.");
        }
      } else if (event === "done") {
        receivedDone = true;
        if (workingEl) workingEl.hidden = true;
        if (streamBadgeEl) {
          streamBadgeEl.textContent = "STREAMED";
          streamBadgeEl.classList.add("is-complete");
        }
        if (plannerBadgeEl && data.planner_mode) {
          plannerBadgeEl.textContent = String(data.planner_mode);
        }
        if (tracesEl && stepPills.size === 0 && Array.isArray(data.steps) && data.steps.length) {
          tracesEl.innerHTML = data.steps.map(formatStepTracePill).join("");
        }
        if (data.hitl_pending && typeof data.hitl_pending === "object") {
          if (answerEl && !streamedMarkdown.trim()) {
            answerEl.innerHTML = renderSafeMarkdown(
              "Please review and confirm the action below so I can proceed.",
            );
          }
          attachHitlApproval(hitlEl, data.hitl_pending, message);
        } else if (answerEl && typeof data.answer === "string" && data.answer.length > 0) {
          streamedMarkdown = data.answer;
          answerEl.innerHTML = renderSafeMarkdown(streamedMarkdown);
        }
        const links = Array.isArray(data.links)
          ? data.links
          : Array.isArray(data.deep_links)
            ? data.deep_links
            : [];
        const linksMarkup = buildLinksHtml(links);
        if (linksEl && linksMarkup) {
          linksEl.innerHTML = linksMarkup;
          linksEl.hidden = false;
        }
        msgsEl.scrollTop = msgsEl.scrollHeight;
      }
    };

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let sseBuffer = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (value) {
          sseBuffer += decoder.decode(value, { stream: !done });
        }
        if (done) {
          sseBuffer += `${decoder.decode()}\n\n`;
        }
        const parsed = parseCopilotSseChunk(sseBuffer);
        sseBuffer = parsed.remainder;
        for (const ev of parsed.events) {
          handleSseEvent(ev);
        }
        if (done) break;
      }
    } catch {
      /* finalize gracefully below if stream aborted */
    }

    if (!receivedDone) {
      if (workingEl) workingEl.hidden = true;
      if (streamBadgeEl) {
        streamBadgeEl.textContent = "STREAM ENDED";
        streamBadgeEl.classList.add("is-complete");
      }
    }
  };

  let activeSessionId = `sess-${tenantId}-${principal}`;
  const providerBadgeEl = document.getElementById("envoy-provider-badge");

  const hydrateCopilotHistory = async () => {
    const scopeKey = `${tenantId}:${principal}`;
    if (hydratedKey === scopeKey) return;
    hydratedKey = scopeKey;
    try {
      const res = await fetch(`/api/agent/sessions${buildCopilotQuery()}`, {
        cache: "no-store",
      });
      if (!res.ok) return;
      const data = await res.json().catch(() => ({}));
      if (providerBadgeEl && data.provider_mode) {
        const isLive = String(data.provider_mode).includes("anthropic");
        providerBadgeEl.textContent = isLive
          ? `Anthropic · ${data.default_model || "Claude"}`
          : "Offline Fallback · Set ANTHROPIC_API_KEY";
        providerBadgeEl.className = `pill ${isLive ? "pill-success" : "pill-info"} mono portico-ui-debug`;
      }
      const sessions = Array.isArray(data.sessions) ? data.sessions : [];
      const first = sessions[0];
      if (first?.session_id) activeSessionId = first.session_id;
      const turns = Array.isArray(first?.turns) ? first.turns : [];
      const pendingHitl =
        data.pending_hitl && typeof data.pending_hitl === "object" ? data.pending_hitl : null;
      if (turns.length === 0 && !pendingHitl) return;
      msgsEl.innerHTML = "";
      let lastUserMessage = "";
      for (const turn of turns) {
        if (turn?.role === "user") {
          lastUserMessage = String(turn.message || "");
          appendMsg(escapeHtml(lastUserMessage), true);
        } else if (turn?.role === "assistant") {
          renderCompletedAssistantCard(turn, lastUserMessage || "Repeat action", {
            historyBadge: true,
          });
        }
      }
      if (pendingHitl && pendingHitl.hitl_pending) {
        renderCompletedAssistantCard(pendingHitl, lastUserMessage || "Resume action", {
          historyBadge: true,
        });
      }
    } catch {
      /* non-fatal: keep welcome card if history fetch fails */
    }
  };

  clearBtn?.addEventListener("click", async () => {
    clearBtn.disabled = true;
    try {
      const res = await fetch(
        `/api/agent/sessions/${encodeURIComponent(activeSessionId)}${buildCopilotQuery()}`,
        {
          method: "DELETE",
        },
      );
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        renderBlockedCard(res.status, err);
        showToast(err.reason || "Unable to clear Envoy session");
        return;
      }
      msgsEl.innerHTML = initialWelcomeHtml;
      hydratedKey = `${tenantId}:${principal}`;
      showToast("Cleared Envoy conversation history");
    } catch {
      showToast("Unable to clear Envoy session");
    } finally {
      clearBtn.disabled = false;
    }
  });

  const buildContextualChatPrompt = () => {
    const activePath = getCurrentPath();
    if (activePath.startsWith("/glossary/")) {
      const termId = activePath.slice("/glossary/".length).split(/[/?#]/)[0];
      if (termId) {
        return `Inspect business glossary term ${decodeURIComponent(termId)} including its definition, owner, and linked data assets`;
      }
    }
    if (activePath.startsWith("/catalog/")) {
      const assetId = activePath.slice("/catalog/".length).split(/[/?#]/)[0];
      if (assetId) {
        return `Trace lineage and inspect schema and CLS masking for ${decodeURIComponent(assetId)}`;
      }
    }
    if (activePath.startsWith("/marketplace/")) {
      const productId = activePath.slice("/marketplace/".length).split(/[/?#]/)[0];
      if (productId) {
        return `Inspect data product ${decodeURIComponent(productId)} in the marketplace`;
      }
    }
    if (activePath === "/marketplace") {
      return "Browse data marketplace products";
    }
    if (activePath.startsWith("/workflows")) {
      return "List my open workflow tasks and SLA status";
    }
    return `Explain the current page (${activePath}) and any relevant details`;
  };

  const runContextualAction = async (kind) => {
    const activePath = getCurrentPath();
    const sym = resolveEffectiveSymbol();
    if (kind === "workflow-tasks") {
      appendMsg("List my open workflow tasks & SLA status via MCP", true);
      await invokeMcp("workflows.list_tasks", {}, false);
    } else if (kind === "summarize") {
      appendMsg(`Summarize current screen (${activePath})`, true);
      const slots = Array.from(document.querySelectorAll("portico-slot, portico-iframe-slot")).map(
        (s) =>
          `${s.getAttribute("title") || s.getAttribute("widget-id")} [${s.dataset.slotHealth || "healthy"}]`,
      );
      appendMsg(
        `<div><strong>Screen Summary:</strong> <code>${escapeHtml(activePath)}</code> · principal=<code>${escapeHtml(principal)}</code> · symbol=<code>${escapeHtml(activeSymbol)}</code></div>
         <div class="text-muted" style="font-size:11.5px;">Mounted portlets (${slots.length}): ${escapeHtml(slots.join(", ") || "Console view")}</div>`,
      );
    } else if (kind === "query-symbol") {
      appendMsg(`Query records for ${sym} via MCP`, true);
      await invokeMcp(queryTool, { symbol: sym }, false);
    } else if (kind === "tools") {
      appendMsg("List my authorized MCP tools", true);
      const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
      const res = await fetch(`/api/mcp/tools${qs}`, { cache: "no-store" });
      const d = res.ok ? await res.json() : {};
      const list = Array.isArray(d.tools) ? d.tools : [];
      appendMsg(
        `<div><strong>${list.length} Manifest-Derived MCP Tools</strong></div>
         <div class="mono" style="font-size:11px;">${list.map((t) => `${escapeHtml(t.name)} (${t.requires_human_approval ? "HITL" : "auto"})`).join("<br/>")}</div>`,
      );
    } else if (kind === "export-hitl") {
      appendMsg(`Run ${exportTool} for ${sym} (testing HITL gate)`, true);
      await invokeMcp(exportTool, { symbol: sym }, false);
    } else if (kind === "chat-context") {
      const prompt = buildContextualChatPrompt();
      appendMsg(escapeHtml(prompt), true);
      await sendCopilotChat(prompt);
    }
  };

  drawer.querySelectorAll("[data-copilot-prompt]").forEach((btn) => {
    btn.addEventListener("click", () =>
      runContextualAction(btn.getAttribute("data-copilot-prompt")),
    );
  });

  form?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = input?.value?.trim();
    if (!q) return;
    if (input) input.value = "";
    appendMsg(escapeHtml(q), true);
    await sendCopilotChat(q);
  });

  const setOpen = (open) => {
    if (open && !isFeatureEnabled("ui.copilot_drawer", true, config)) {
      return;
    }
    drawer.hidden = !open;
    document.body.classList.toggle("portico-copilot-open", open);
    toggleBtn?.classList.toggle("is-active", open);
    toggleBtn?.setAttribute("aria-expanded", String(open));
    if (open) {
      hydrateCopilotHistory();
      input?.focus();
    }
  };
  const stripStreamingAssistPreview = (raw) => {
    const str = String(raw || "");
    const propStart = str.search(/<proposal>/i);
    const reasoningOnly = propStart >= 0 ? str.slice(0, propStart) : str;
    return reasoningOnly
      .replace(/<\/?reasoning>/gi, "")
      .replace(/<\/?proposal>/gi, "")
      .trim();
  };

  const renderAssistProposalCard = (proposalEl, data, detail) => {
    if (!proposalEl) return;
    const proposedValue = String(data?.proposal?.value || data?.answer || "").trim();
    if (!proposedValue) return;
    const title = String(data?.proposal?.label || detail?.proposalTitle || "Proposed Result");
    const targetKind = String(data?.proposal?.target_kind || detail?.targetKind || "advisory");
    const acceptLabel = String(
      detail?.acceptLabel || (targetKind === "textarea" ? "Accept & Fill Form" : "Accept"),
    );

    const previewHtml =
      targetKind === "textarea"
        ? `<div class="portico-envoy-proposal-preview portico-envoy-proposal-plain">${escapeHtml(proposedValue)}</div>`
        : `<div class="portico-envoy-proposal-preview portico-copilot-answer">${renderSafeMarkdown(proposedValue)}</div>`;

    proposalEl.innerHTML = `<div class="portico-envoy-proposal-card" data-envoy-proposal-card="true">
        <div class="w-row" style="gap:6px;align-items:center;margin-bottom:6px;">
          <span class="pill pill-primary" style="font-size:10.5px;">${escapeHtml(title)}</span>
          <span class="text-muted" data-envoy-proposal-status="true" style="font-size:11px;">Awaiting your decision</span>
        </div>
        ${previewHtml}
        <div class="w-inline" style="gap:6px;margin-top:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm btn-primary" data-envoy-proposal-accept="true">${escapeHtml(acceptLabel)}</button>
          <button type="button" class="btn btn-sm" data-envoy-proposal-dismiss="true">Dismiss</button>
        </div>
      </div>`;
    proposalEl.hidden = false;

    const cardEl = proposalEl.querySelector("[data-envoy-proposal-card]");
    const statusEl = proposalEl.querySelector("[data-envoy-proposal-status]");
    const acceptBtn = proposalEl.querySelector("[data-envoy-proposal-accept]");
    const dismissBtn = proposalEl.querySelector("[data-envoy-proposal-dismiss]");

    acceptBtn?.addEventListener("click", async () => {
      if (acceptBtn.disabled) return;
      acceptBtn.disabled = true;
      if (dismissBtn) dismissBtn.disabled = true;
      const origAcceptText = acceptBtn.textContent;
      acceptBtn.textContent = "Applying…";
      if (statusEl) statusEl.textContent = "Applying…";
      try {
        let outcome = null;
        if (typeof detail?.onAccept === "function") {
          outcome = await detail.onAccept(proposedValue, data);
        }
        acceptBtn.textContent = "Accepted ✓";
        if (statusEl) statusEl.textContent = "Accepted & saved";
        cardEl?.classList.add("is-accepted");
        if (outcome && outcome.closeDrawer) {
          window.setTimeout(() => setOpen(false), 320);
        }
      } catch (err) {
        acceptBtn.disabled = false;
        if (dismissBtn) dismissBtn.disabled = false;
        acceptBtn.textContent = origAcceptText;
        if (statusEl) statusEl.textContent = "Failed — try again";
        showToast(`Unable to apply accepted result: ${String(err?.message || err)}`);
      }
    });

    dismissBtn?.addEventListener("click", () => {
      if (dismissBtn.disabled) return;
      dismissBtn.disabled = true;
      if (acceptBtn) acceptBtn.disabled = true;
      dismissBtn.textContent = "Dismissed";
      if (statusEl) statusEl.textContent = "Not applied";
      cardEl?.classList.add("is-dismissed");
      showToast("Dismissed Envoy suggestion — ask a follow-up in chat to refine");
      input?.focus();
    });
  };

  const runAssistInDrawer = async (detail) => {
    if (!detail || typeof detail !== "object") return;
    setOpen(true);
    const userLabel = String(detail.userLabel || detail.prompt || "Ask Envoy").trim();
    appendMsg(escapeHtml(userLabel), true);

    const card = appendMsg(
      `<div class="w-inline" style="flex-wrap:wrap;gap:6px;align-items:center;">
         <span class="portico-envoy-sender">Envoy</span>
         <span class="text-muted" data-envoy-working="true" style="font-size:11px;">Working…</span>
         <span class="pill pill-info mono portico-ui-debug" data-copilot-planner-badge="true" style="font-size:10px;">assist…</span>
       </div>
       <div class="portico-copilot-traces portico-ui-debug w-inline" data-copilot-traces="true"></div>
       <div class="portico-copilot-answer" data-envoy-reasoning="true"></div>
       <div data-envoy-proposal-host="true" hidden></div>`,
    );

    const workingEl = card.querySelector("[data-envoy-working]");
    const plannerBadgeEl = card.querySelector("[data-copilot-planner-badge]");
    const tracesEl = card.querySelector("[data-copilot-traces]");
    const reasoningEl = card.querySelector("[data-envoy-reasoning]");
    const proposalHost = card.querySelector("[data-envoy-proposal-host]");

    const reqPayload = {
      kind: String(detail.kind || "metadata_draft"),
      domain_id: detail.domain_id || undefined,
      entity_id: detail.entity_id || undefined,
      prompt: String(detail.prompt || userLabel),
      context: detail.context && typeof detail.context === "object" ? detail.context : {},
    };

    const qs = buildCopilotQuery();
    const finalizeAssist = (data) => {
      if (workingEl) workingEl.hidden = true;
      if (plannerBadgeEl && data?.planner_mode) {
        plannerBadgeEl.textContent = String(data.planner_mode);
      }
      if (tracesEl && tracesEl.children.length === 0 && Array.isArray(data?.steps) && data.steps.length) {
        tracesEl.innerHTML = data.steps.map(formatStepTracePill).join("");
      }
      const reasoningText = String(data?.reasoning || "").trim();
      if (reasoningEl) {
        reasoningEl.innerHTML = reasoningText
          ? `<div class="portico-envoy-reasoning-label">How Envoy worked this out</div>${renderSafeMarkdown(reasoningText)}`
          : "";
      }
      renderAssistProposalCard(proposalHost, data, detail);
      msgsEl.scrollTop = msgsEl.scrollHeight;
    };

    try {
      const res = await fetch(`/api/agent/assist/stream${qs}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
        },
        body: JSON.stringify(reqPayload),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        if (workingEl) workingEl.hidden = true;
        renderBlockedCard(res.status, errData);
        return;
      }

      const contentType = res.headers?.get?.("content-type") || "";
      if (!contentType.includes("text/event-stream") || typeof res.body?.getReader !== "function") {
        const data = await res.json().catch(() => ({}));
        if (data.ok === false) {
          if (workingEl) workingEl.hidden = true;
          renderBlockedCard(res.status, data);
        } else {
          finalizeAssist(data);
        }
        return;
      }

      const stepPills = new Map();
      let streamedRaw = "";
      let receivedDone = false;

      const handleEvent = ({ event, data }) => {
        if (!data || typeof data !== "object") return;
        if (event === "session") {
          if (plannerBadgeEl && data.planner_mode) {
            plannerBadgeEl.textContent = String(data.planner_mode);
          }
        } else if (event === "tool_start") {
          if (workingEl) {
            workingEl.textContent = `Checking ${String(data.tool || "context")}…`;
          }
          const stepKey = String(data.step ?? stepPills.size + 1);
          const pill = document.createElement("span");
          pill.className = "pill pill-warning mono portico-copilot-trace-pending";
          pill.dataset.copilotStep = stepKey;
          pill.style.fontSize = "10px";
          pill.textContent = `${stepKey}. ${data.tool || "tool"} · RUNNING…`;
          tracesEl?.appendChild(pill);
          stepPills.set(stepKey, pill);
          msgsEl.scrollTop = msgsEl.scrollHeight;
        } else if (event === "tool_result") {
          const stepKey = String(data.step ?? "");
          let pill = stepPills.get(stepKey);
          if (!pill) {
            pill = document.createElement("span");
            pill.dataset.copilotStep = stepKey;
            pill.style.fontSize = "10px";
            tracesEl?.appendChild(pill);
            stepPills.set(stepKey, pill);
          }
          const decision = String(data.decision || "allow").toLowerCase();
          pill.className =
            decision === "deny" || decision === "denied"
              ? "pill pill-danger mono"
              : "pill pill-success mono";
          pill.textContent = `${stepKey}. ${data.tool || "tool"} · ${decision.toUpperCase()}`;
          msgsEl.scrollTop = msgsEl.scrollHeight;
        } else if (event === "token") {
          const piece = typeof data.delta === "string" ? data.delta : typeof data.text === "string" ? data.text : "";
          if (piece) {
            streamedRaw += piece;
            if (workingEl) {
              workingEl.textContent = /<proposal>/i.test(streamedRaw)
                ? "Preparing proposal…"
                : "Reasoning…";
            }
            const preview = stripStreamingAssistPreview(streamedRaw);
            if (reasoningEl && preview) {
              reasoningEl.innerHTML = `<div class="portico-envoy-reasoning-label">How Envoy worked this out</div>${renderSafeMarkdown(preview)}`;
              msgsEl.scrollTop = msgsEl.scrollHeight;
            }
          }
        } else if (event === "error") {
          receivedDone = true;
          if (workingEl) workingEl.hidden = true;
          if (reasoningEl) {
            reasoningEl.innerHTML = renderSafeMarkdown(data.reason || "Envoy assist failed.");
          }
        } else if (event === "done") {
          receivedDone = true;
          finalizeAssist(data);
        }
      };

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let sseBuffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (value) sseBuffer += decoder.decode(value, { stream: !done });
        if (done) sseBuffer += `${decoder.decode()}\n\n`;
        const parsed = parseCopilotSseChunk(sseBuffer);
        sseBuffer = parsed.remainder;
        for (const ev of parsed.events) handleEvent(ev);
        if (done) break;
      }

      if (!receivedDone) {
        if (workingEl) workingEl.hidden = true;
      }
    } catch {
      try {
        const fallbackRes = await fetch(`/api/agent/assist${qs}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(reqPayload),
        });
        const data = await fallbackRes.json().catch(() => ({}));
        if (!fallbackRes.ok || data.ok === false) {
          if (workingEl) workingEl.hidden = true;
          renderBlockedCard(fallbackRes.status, data);
        } else {
          finalizeAssist(data);
        }
      } catch (err) {
        if (workingEl) workingEl.hidden = true;
        if (reasoningEl) {
          reasoningEl.innerHTML = renderSafeMarkdown(
            `Unable to reach Envoy right now (${String(err?.message || err)}).`,
          );
        }
      }
    } finally {
      if (typeof detail?.onComplete === "function") {
        detail.onComplete();
      }
    }
  };

  window.addEventListener("portico.cmd.v1.envoy_assist", (ev) => {
    if (ev?.detail) {
      runAssistInDrawer(ev.detail);
    }
  });

  window.addEventListener("portico.event.v1.feature_flags_updated", () => {
    if (!isFeatureEnabled("ui.copilot_drawer", true, config) && !drawer.hidden) {
      setOpen(false);
    }
  });
  toggleBtn?.addEventListener("click", () => setOpen(drawer.hidden));
  closeBtn?.addEventListener("click", () => {
    setOpen(false);
    toggleBtn?.focus();
  });
  drawer.addEventListener("keydown", (ev) => trapFocusKeydown(drawer, ev));
  document.getElementById("portico-quick-peek")?.addEventListener("keydown", (ev) => {
    trapFocusKeydown(document.getElementById("portico-quick-peek"), ev);
  });
  window.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      setOpen(drawer.hidden);
    } else if (ev.key === "Escape" && !drawer.hidden) {
      setOpen(false);
      toggleBtn?.focus();
    }
  });
}

/**
 * Wire Dev Harness Drawer (`#portico-dev-harness`): live slot fault injector,
 * event bus inspector & emitter, `?mfe-override=` hot URL override, and `Cmd/Ctrl+Shift+D`.
 */
export function wireDevHarnessDrawer(config = {}) {
  const drawer = document.getElementById("portico-dev-harness");
  const toggleBtn = document.getElementById("btn-dev-harness-toggle");
  const closeBtn = document.getElementById("portico-dev-harness-close");
  const slotList = document.getElementById("dev-slot-list");
  const scanBtn = document.getElementById("dev-refresh-slots");
  const busForm = document.getElementById("dev-bus-form");
  const busLog = document.getElementById("dev-bus-log");
  const busClearBtn = document.getElementById("dev-bus-clear");
  const overrideForm = document.getElementById("dev-override-form");
  const overrideSliceInput = document.getElementById("dev-override-slice");
  const overrideUrlInput = document.getElementById("dev-override-url");
  const overrideClearBtn = document.getElementById("dev-override-clear");
  const diagnosticsToggle = document.getElementById("dev-toggle-diagnostics");
  const uiDebugToggle = document.getElementById("dev-toggle-portal-ui-debug");
  const demoGuideToggle = document.getElementById("dev-toggle-ui-demo-guide");
  if (!drawer) return;

  const syncShadowUiDebug = (enabled) => {
    document.documentElement.dataset.portalUiDebug = enabled ? "true" : "false";
    document.querySelectorAll("*").forEach((el) => {
      if (el.tagName && el.tagName.includes("-") && el.shadowRoot) {
        if (enabled) el.setAttribute("data-ui-debug", "true");
        else el.removeAttribute("data-ui-debug");
      }
    });
  };
  if (uiDebugToggle) {
    uiDebugToggle.checked = document.documentElement?.dataset?.portalUiDebug === "true";
    uiDebugToggle.addEventListener("change", async () => {
      const enabled = Boolean(uiDebugToggle.checked);
      uiDebugToggle.disabled = true;
      try {
        const principal = getActivePrincipal(config);
        const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
        const res = await fetch(`/api/ops/feature-flags/PORTAL_UI_DEBUG${qs}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            default_state: enabled ? "enabled" : "disabled",
          }),
        });
        if (!res.ok) {
          uiDebugToggle.checked = !enabled;
          const err = await res.json().catch(() => ({}));
          showToast(err.error || "Only Portal Engineers can change PORTAL_UI_DEBUG");
          return;
        }
        syncShadowUiDebug(enabled);
        showToast(
          enabled
            ? "PORTAL_UI_DEBUG enabled — reloading to show implementation details"
            : "PORTAL_UI_DEBUG disabled — reloading clean business view",
        );
        window.location.reload();
      } catch {
        uiDebugToggle.checked = !enabled;
        showToast("Failed to update PORTAL_UI_DEBUG");
      } finally {
        uiDebugToggle.disabled = false;
      }
    });
  }
  if (demoGuideToggle) {
    demoGuideToggle.addEventListener("change", async () => {
      const enabled = Boolean(demoGuideToggle.checked);
      demoGuideToggle.disabled = true;
      try {
        const principal = getActivePrincipal(config);
        const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
        const res = await fetch(`/api/ops/feature-flags/ui.demo_guide${qs}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            default_state: enabled ? "enabled" : "disabled",
          }),
        });
        if (!res.ok) {
          demoGuideToggle.checked = !enabled;
          const err = await res.json().catch(() => ({}));
          showToast(err.error || "Unable to update ui.demo_guide");
          return;
        }
        showToast(
          enabled
            ? "ui.demo_guide enabled — reloading to show Guided Demo drawer"
            : "ui.demo_guide disabled — reloading to hide Guided Demo drawer",
        );
        window.location.reload();
      } catch {
        demoGuideToggle.checked = !enabled;
        showToast("Failed to update ui.demo_guide");
      } finally {
        demoGuideToggle.disabled = false;
      }
    });
  }

  const DEV_DIAG_STORAGE_KEY = "portico.dev.diagnostics.v1";
  const applyDevDiagnostics = (enabled) => {
    document.documentElement.dataset.devDiagnostics = enabled ? "on" : "off";
    if (diagnosticsToggle) diagnosticsToggle.checked = enabled;
  };
  try {
    applyDevDiagnostics(window.localStorage.getItem(DEV_DIAG_STORAGE_KEY) === "on");
  } catch {
    applyDevDiagnostics(false);
  }
  diagnosticsToggle?.addEventListener("change", () => {
    const enabled = Boolean(diagnosticsToggle.checked);
    applyDevDiagnostics(enabled);
    try {
      window.localStorage.setItem(DEV_DIAG_STORAGE_KEY, enabled ? "on" : "off");
    } catch {
      /* ignore storage quota errors */
    }
    showToast(
      enabled
        ? "Dev diagnostics enabled (showing store backend badges)"
        : "Dev diagnostics hidden",
    );
  });

  const devDefaults = config.devHarnessDefaults || {};

  const busEntries = [];
  const appendBusLog = (topic, detail) => {
    const ts = new Date().toISOString().slice(11, 19);
    let summary = "";
    try {
      summary = JSON.stringify(detail ?? {});
    } catch {
      summary = String(detail ?? "");
    }
    busEntries.unshift(`[${ts}] ${topic} ${summary}`);
    if (busEntries.length > 40) busEntries.pop();
    if (busLog) {
      busLog.innerHTML = busEntries.map((line) => `<div>${escapeHtml(line)}</div>`).join("");
    }
  };

  for (const topic of [
    "portico.event.v1.symbol_selected",
    "portico.event.v1.principal_changed",
    "portico.event.v1.revocation_changed",
    "portico.event.v1.audit_updated",
    "portico.event.v1.policy_reloaded",
    "portico.event.v1.notification_pushed",
  ]) {
    window.addEventListener(topic, (ev) => appendBusLog(topic, ev.detail));
  }

  const renderSlotList = () => {
    if (!slotList) return;
    const allSlots = Array.from(document.querySelectorAll("portico-iframe-slot, portico-slot")).filter(
      (el) =>
        el.tagName.toLowerCase() === "portico-iframe-slot" ||
        Boolean(el.querySelector("portico-render-slot")),
    );
    if (allSlots.length === 0) {
      slotList.innerHTML = `<div class="text-muted" style="font-size:12px;">No iframe-slot or render-slot portlets mounted on this view. Visit a slot view or Workspace to run live fault drills.</div>`;
      return;
    }
    slotList.innerHTML = allSlots
      .map((el) => {
        const tileId = el.getAttribute("tile-id") || el.getAttribute("widget-id") || "slot";
        const runtime = el.tagName.toLowerCase() === "portico-iframe-slot" ? "iframe" : "render-slot";
        const health = el.dataset.slotHealth || "healthy";
        const pillCls =
          health === "failed"
            ? "pill-danger"
            : health === "degraded"
              ? "pill-warning"
              : health === "recovering"
                ? "pill-info"
                : "pill-success";
        const crashBtn =
          runtime === "iframe"
            ? `<button type="button" class="btn btn-sm" data-dev-fault="crash" data-dev-tile="${escapeHtml(tileId)}">Crash</button>`
            : "";
        return `<div class="portico-dev-slot-row" data-dev-slot-row="${escapeHtml(tileId)}">
          <div class="w-row">
            <span class="mono" style="font-size:12px;"><strong>${escapeHtml(tileId)}</strong> <span class="text-muted">(${escapeHtml(runtime)})</span></span>
            <span class="pill ${pillCls} mono" style="font-size:10px;">${escapeHtml(health.toUpperCase())}</span>
          </div>
          <div class="w-inline" style="flex-wrap:wrap;gap:6px;">
            <button type="button" class="btn btn-sm" data-dev-fault="error" data-dev-tile="${escapeHtml(tileId)}">503 Fail</button>
            <button type="button" class="btn btn-sm" data-dev-fault="degraded" data-dev-tile="${escapeHtml(tileId)}">Degraded</button>
            ${crashBtn}
            <button type="button" class="btn btn-sm btn-primary" data-dev-fault="recover" data-dev-tile="${escapeHtml(tileId)}">Recover</button>
          </div>
        </div>`;
      })
      .join("");
  };

  slotList?.addEventListener("click", (ev) => {
    const btn = ev.target.closest?.("button[data-dev-fault]");
    if (!btn) return;
    const tileId = btn.getAttribute("data-dev-tile");
    const fault = btn.getAttribute("data-dev-fault");
    const target = Array.from(document.querySelectorAll("portico-iframe-slot, portico-slot")).find(
      (el) => (el.getAttribute("tile-id") || el.getAttribute("widget-id")) === tileId,
    );
    if (target && typeof target.porticoInjectFault === "function") {
      target.porticoInjectFault(fault);
      appendBusLog("portico.dev.v1.fault_drill", { tile_id: tileId, fault });
      setTimeout(renderSlotList, DEV_SLOT_REFRESH_FAST_MS);
      setTimeout(renderSlotList, DEV_SLOT_REFRESH_SETTLE_MS);
    }
  });

  busForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const symbol =
      document.getElementById("dev-bus-symbol")?.value ||
      devDefaults.symbol ||
      config.defaultSymbol ||
      "ALL";
    const channel = document.getElementById("dev-bus-channel")?.value || "default";
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.symbol_selected", {
        detail: { symbol, channel, source: "dev-harness" },
      }),
    );
    showToast(`Emitted symbol_selected (${symbol} · ch:${channel})`);
  });

  busClearBtn?.addEventListener("click", () => {
    busEntries.length = 0;
    if (busLog) busLog.textContent = "Bus log cleared — waiting for portico.event.v1.* traffic…";
  });

  const curOverride = new URLSearchParams(window.location.search).get("mfe-override");
  if (curOverride && curOverride.includes("=")) {
    const idx = curOverride.indexOf("=");
    if (overrideSliceInput) overrideSliceInput.value = curOverride.slice(0, idx);
    if (overrideUrlInput) overrideUrlInput.value = curOverride.slice(idx + 1);
  } else if (overrideSliceInput && !overrideSliceInput.value && devDefaults.slice) {
    overrideSliceInput.placeholder = devDefaults.slice;
  }

  overrideForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const slice = (overrideSliceInput?.value || "").trim();
    const url = (overrideUrlInput?.value || "").trim();
    if (!slice || !url) return;
    const next = new URL(window.location.href);
    next.searchParams.set("mfe-override", `${slice}=${url}`);
    window.location.assign(`${next.pathname}${next.search}`);
  });

  overrideClearBtn?.addEventListener("click", () => {
    const next = new URL(window.location.href);
    next.searchParams.delete("mfe-override");
    window.location.assign(`${next.pathname}${next.search}`);
  });

  const setOpen = (open) => {
    drawer.hidden = !open;
    document.body.classList.toggle("portico-dev-open", open);
    toggleBtn?.setAttribute("aria-expanded", String(open));
    if (open) renderSlotList();
  };

  toggleBtn?.addEventListener("click", () => setOpen(drawer.hidden));
  closeBtn?.addEventListener("click", () => setOpen(false));
  scanBtn?.addEventListener("click", renderSlotList);
  document.addEventListener("click", (ev) => {
    const opener = ev.target?.closest?.("[data-open-dev-harness]");
    if (!opener) return;
    ev.preventDefault();
    setOpen(true);
  });

  window.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && ev.key.toLowerCase() === "d") {
      ev.preventDefault();
      setOpen(drawer.hidden);
    } else if (ev.key === "Escape" && !drawer.hidden) {
      setOpen(false);
    }
  });
}

const DEMO_GUIDE_STORAGE_KEY = "portico.demo_guide.state.v1";

function readDemoStorageRaw() {
  try {
    return (
      window.localStorage?.getItem(DEMO_GUIDE_STORAGE_KEY) ||
      window.sessionStorage?.getItem(DEMO_GUIDE_STORAGE_KEY) ||
      null
    );
  } catch {
    return null;
  }
}

function loadDemoGuideState() {
  try {
    const raw = readDemoStorageRaw();
    if (!raw) return { open: false, actId: "", done: [], updatedAt: 0 };
    const parsed = JSON.parse(raw);
    return {
      open: Boolean(parsed?.open),
      actId: typeof parsed?.actId === "string" ? parsed.actId : "",
      done: Array.isArray(parsed?.done) ? parsed.done.filter((x) => typeof x === "string") : [],
      updatedAt: typeof parsed?.updatedAt === "number" && Number.isFinite(parsed.updatedAt) ? parsed.updatedAt : 0,
    };
  } catch {
    return { open: false, actId: "", done: [], updatedAt: 0 };
  }
}

function saveDemoGuideState(state) {
  const serialized = JSON.stringify(state);
  try {
    window.localStorage?.setItem(DEMO_GUIDE_STORAGE_KEY, serialized);
  } catch {
    // ignore storage quota / privacy mode errors
  }
  try {
    window.sessionStorage?.setItem(DEMO_GUIDE_STORAGE_KEY, serialized);
  } catch {
    // ignore storage quota / privacy mode errors
  }
}

function buildStepHref(route, personaSlug, config) {
  const raw = String(route || "/home");
  const [pathPart, queryPart = ""] = raw.split("?");
  const params = new URLSearchParams(queryPart);
  if (personaSlug) params.set("principal", personaSlug);
  const tenant = getActiveTenant(config);
  if (tenant && tenant !== "production") params.set("tenant", tenant);
  const qs = params.toString();
  return qs ? `${pathPart}?${qs}` : pathPart;
}

/**
 * Feature-flagged Guided Demo Scenarios & Stakeholder Feedback Drawer (`ui.demo_guide`).
 * Hidden by default; hydrates scenarios from `/api/demo/scenarios` and persists audience
 * feedback via `/api/demo/feedback`.
 */
export function wireDemoGuideDrawer(config = {}) {
  const drawer = document.getElementById("portico-demo-guide-drawer");
  const toggleBtn = document.getElementById("btn-demo-guide-toggle");
  const closeBtn = document.getElementById("btn-demo-guide-close");
  const resetBtn = document.getElementById("btn-demo-guide-reset");
  const actTabsEl = document.getElementById("portico-demo-act-tabs");
  const actSummaryEl = document.getElementById("portico-demo-act-summary");
  const stepListEl = document.getElementById("portico-demo-step-list");
  const fbPromptEl = document.getElementById("portico-demo-feedback-prompt");
  const fbCountEl = document.getElementById("portico-demo-feedback-count");
  const fbForm = document.getElementById("portico-demo-feedback-form");
  const fbRatingEl = document.getElementById("portico-demo-fb-rating");
  const fbReviewerEl = document.getElementById("portico-demo-fb-reviewer");
  const fbCommentEl = document.getElementById("portico-demo-fb-comment");
  const fbSubmitBtn = document.getElementById("btn-demo-fb-submit");
  const fbExportBtn = document.getElementById("btn-demo-fb-export");
  const fbListEl = document.getElementById("portico-demo-feedback-list");
  if (!drawer || !toggleBtn) return;

  const uiState = loadDemoGuideState();
  const assetV = document.querySelector('meta[name="portico-asset-v"]')?.getAttribute("content") || "1";
  const scenariosCacheKey = `portico.demo.scenarios.v1.${assetV}`;
  const readCachedCatalog = () => {
    try {
      const raw = window.sessionStorage?.getItem(scenariosCacheKey);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  };
  const writeCachedCatalog = (cat) => {
    try {
      if (cat) window.sessionStorage?.setItem(scenariosCacheKey, JSON.stringify(cat));
    } catch {
      // ignore storage quota errors
    }
  };
  let catalog = readCachedCatalog();
  let feedbackEntries = [];
  let loaded = false;

  const currentAct = () => {
    const acts = catalog?.acts || [];
    if (!acts.length) return null;
    return acts.find((a) => a.id === uiState.actId) || acts[0];
  };

  const renderFeedbackList = () => {
    if (fbCountEl) {
      fbCountEl.textContent = `${feedbackEntries.length} ${feedbackEntries.length === 1 ? "note" : "notes"}`;
    }
    if (!fbListEl) return;
    if (!feedbackEntries.length) {
      fbListEl.innerHTML = `<div class="text-muted" style="font-size:11.5px;">No feedback captured yet.</div>`;
      return;
    }
    const pillCls = (rating) =>
      rating === "smooth"
        ? "pill-success"
        : rating === "high_friction"
          ? "pill-danger"
          : "pill-warning";
    fbListEl.innerHTML = feedbackEntries
      .map(
        (e) =>
          `<div class="portico-demo-fb-item">` +
          `<div class="w-row" style="gap:6px;">` +
          `<span class="pill ${pillCls(e.rating)} mono" style="font-size:10px;">${escapeHtml(e.rating_label || e.rating)}</span>` +
          `<span class="mono text-muted" style="font-size:10px;">${escapeHtml(e.act_id)}</span>` +
          `</div>` +
          `<div style="font-size:12px;margin-top:4px;line-height:1.4;">${escapeHtml(e.comment)}</div>` +
          `<div class="text-muted" style="font-size:10.5px;margin-top:3px;">${escapeHtml(e.reviewer_name || "Stakeholder")} · ${escapeHtml(e.active_route || "/")}</div>` +
          `</div>`,
      )
      .join("");
  };

  const renderActiveAct = () => {
    const act = currentAct();
    if (!act) return;
    uiState.actId = act.id;
    saveDemoGuideState(uiState);

    if (actTabsEl) {
      actTabsEl.innerHTML = (catalog?.acts || [])
        .map((a) => {
          const active = a.id === act.id;
          const total = (a.steps || []).length;
          const doneCount = (a.steps || []).filter((s) => uiState.done.includes(s.id)).length;
          return (
            `<button type="button" role="tab" aria-selected="${active}" ` +
            `class="portico-demo-act-tab${active ? " is-active" : ""}" data-demo-act="${escapeHtml(a.id)}">` +
            `<span>${escapeHtml(a.short_label || a.title)}</span>` +
            `<span class="mono" style="opacity:0.75;font-size:10px;">${doneCount}/${total}</span>` +
            `</button>`
          );
        })
        .join("");
    }

    if (actSummaryEl) {
      const caps = (act.capabilities || [])
        .map((c) => `<span class="pill mono" style="font-size:10px;">${escapeHtml(c)}</span>`)
        .join("");
      actSummaryEl.innerHTML =
        `<div class="w-row" style="gap:6px;align-items:flex-start;">` +
        `<strong style="font-size:13px;">${escapeHtml(act.title)}</strong>` +
        `<span class="pill pill-info mono" style="font-size:10px;">~${escapeHtml(String(act.duration_min || 5))} min</span>` +
        `</div>` +
        `<p class="text-muted" style="margin:4px 0 6px;font-size:12px;line-height:1.4;">${escapeHtml(act.summary || "")}</p>` +
        `<div class="w-inline" style="flex-wrap:wrap;gap:4px;">${caps}</div>`;
    }

    if (fbPromptEl && act.feedback_prompt) {
      fbPromptEl.textContent = act.feedback_prompt;
    }

    if (stepListEl) {
      const activePath = `${window.location.pathname}${window.location.search}`;
      const activePrincipal = getActivePrincipal(config);
      stepListEl.innerHTML = (act.steps || [])
        .map((step, idx) => {
          const isDone = uiState.done.includes(step.id);
          const href = buildStepHref(step.route, step.persona_slug, config);
          const routePath = String(step.route || "").split("?")[0];
          const isCurrent =
            window.location.pathname === routePath &&
            (!step.persona_slug || activePrincipal.toLowerCase() === step.persona_slug.toLowerCase());
          return (
            `<article class="portico-demo-step-card${isCurrent ? " is-current" : ""}${isDone ? " is-done" : ""}" data-demo-step="${escapeHtml(step.id)}">` +
            `<div class="w-row" style="gap:6px;align-items:flex-start;">` +
            `<label class="w-inline" style="gap:6px;cursor:pointer;align-items:flex-start;flex:1;">` +
            `<input type="checkbox" data-demo-check="${escapeHtml(step.id)}"${isDone ? " checked" : ""} style="margin-top:2px;" />` +
            `<span style="font-size:12.5px;font-weight:600;line-height:1.3;">${idx + 1}. ${escapeHtml(step.title)}</span>` +
            `</label>` +
            `<a href="${escapeHtml(href)}" class="btn btn-sm ${isCurrent ? "" : "btn-primary"}" data-demo-go="${escapeHtml(step.id)}">${isCurrent ? "Here ✓" : "Go →"}</a>` +
            `</div>` +
            `<div class="w-inline" style="flex-wrap:wrap;gap:4px;margin-top:5px;">` +
            `<span class="pill pill-info" style="font-size:10px;">${escapeHtml(step.persona_name)} · ${escapeHtml(step.persona_role)}</span>` +
            `<span class="pill mono" style="font-size:10px;">${escapeHtml(step.capability)}</span>` +
            `</div>` +
            `<p style="margin:6px 0 4px;font-size:12px;line-height:1.4;">${escapeHtml(step.instruction)}</p>` +
            `<div class="portico-demo-talking-point"><strong>Say:</strong> ${escapeHtml(step.talking_point)}</div>` +
            `<div class="text-muted" style="font-size:11px;margin-top:4px;"><strong>Verify:</strong> ${escapeHtml(step.expected_outcome)}</div>` +
            `</article>`
          );
        })
        .join("");
      void activePath;
    }
  };

  const syncProgressToServer = () => {
    const qs = buildApiQuery(config);
    const headers = buildApiHeaders(config, { "Content-Type": "application/json" });
    fetch(`/api/demo/progress${qs}`, {
      method: "PUT",
      headers,
      keepalive: true,
      body: JSON.stringify({
        done: uiState.done,
        act_id: uiState.actId || undefined,
        updated_at_ms: uiState.updatedAt || Date.now(),
      }),
    }).catch(() => {
      // localStorage already holds the checklist state as offline fallback
    });
  };

  const loadData = async () => {
    const qs = buildApiQuery(config);
    const headers = buildApiHeaders(config);
    if (catalog) {
      renderActiveAct();
    }
    try {
      const scenPromise = catalog
        ? Promise.resolve(null)
        : fetch(`/api/demo/scenarios${qs}`, { headers, cache: "no-store" });
      const [scenRes, progRes, fbRes] = await Promise.all([
        scenPromise,
        fetch(`/api/demo/progress${qs}`, { headers, cache: "no-store" }),
        fetch(`/api/demo/feedback${qs}`, { headers, cache: "no-store" }),
      ]);
      const progJson = await progRes.json().catch(() => null);
      if (progRes.ok && progJson?.progress && typeof progJson.progress === "object") {
        const srv = progJson.progress;
        const srvUpdated = Number(srv.updated_at_ms || 0);
        const srvDone = Array.isArray(srv.done) ? srv.done.filter((x) => typeof x === "string") : [];
        if (srvUpdated > 0 && srvUpdated >= (uiState.updatedAt || 0)) {
          uiState.done = srvDone;
          if (!uiState.actId && typeof srv.act_id === "string" && srv.act_id) {
            uiState.actId = srv.act_id;
          }
          uiState.updatedAt = srvUpdated;
          saveDemoGuideState(uiState);
        } else if (uiState.done.length > 0 && srvUpdated < (uiState.updatedAt || 0)) {
          syncProgressToServer();
        }
      }
      if (scenRes) {
        const scenJson = await scenRes.json().catch(() => null);
        if (scenRes.ok && scenJson?.catalog) {
          catalog = scenJson.catalog;
          writeCachedCatalog(catalog);
          loaded = true;
          renderActiveAct();
        } else if (stepListEl) {
          stepListEl.innerHTML = `<div class="text-muted" style="font-size:12px;">${escapeHtml(scenJson?.error || "Guided Demo scenarios unavailable.")}</div>`;
        }
      } else if (catalog) {
        loaded = true;
        renderActiveAct();
      }
      const fbJson = await fbRes.json().catch(() => null);
      if (fbRes.ok && Array.isArray(fbJson?.entries)) {
        feedbackEntries = fbJson.entries;
        renderFeedbackList();
      }
    } catch (err) {
      if (!catalog && stepListEl) {
        stepListEl.innerHTML = `<div class="text-muted" style="font-size:12px;">Failed to load scenarios: ${escapeHtml(String(err?.message || err))}</div>`;
      }
    }
  };

  const setOpen = (open) => {
    drawer.hidden = !open;
    if (open) {
      document.documentElement.dataset.demoGuideOpen = "true";
    } else {
      delete document.documentElement.dataset.demoGuideOpen;
    }
    uiState.open = open;
    saveDemoGuideState(uiState);
    toggleBtn.setAttribute("aria-expanded", String(open));
    if (open) {
      if (!loaded) {
        loadData();
      } else {
        renderActiveAct();
      }
    }
  };

  toggleBtn.addEventListener("click", () => setOpen(drawer.hidden));
  closeBtn?.addEventListener("click", () => setOpen(false));
  resetBtn?.addEventListener("click", () => {
    uiState.done = [];
    uiState.updatedAt = Date.now();
    saveDemoGuideState(uiState);
    syncProgressToServer();
    renderActiveAct();
    showToast("Guided Demo checklist progress reset");
  });

  // In ephemeral PORTICO_DEMO_MODE=1 environments, inject a 1-click "Reset Data" button + native
  // <dialog> confirmation modal right beside the checklist Reset button.
  if (config.demoMode === true && resetBtn?.parentElement && !document.getElementById("btn-demo-env-reset")) {
    resetBtn.textContent = "Reset Steps";
    resetBtn.title = "Clear Guided Demo step checkboxes only";
    const envResetBtn = document.createElement("button");
    envResetBtn.type = "button";
    envResetBtn.id = "btn-demo-env-reset";
    envResetBtn.className = "btn btn-sm portico-demo-env-reset-btn";
    envResetBtn.textContent = "Reset Data";
    envResetBtn.title = "Restore all demo datasets, workflows, glossary, DQ incidents, and audit trail to the golden seed";
    resetBtn.parentElement.insertBefore(envResetBtn, resetBtn);

    let resetDialog = document.getElementById("portico-demo-reset-dialog");
    if (!(resetDialog instanceof HTMLDialogElement)) {
      resetDialog = document.createElement("dialog");
      resetDialog.id = "portico-demo-reset-dialog";
      resetDialog.className = "portico-demo-reset-dialog";
      resetDialog.setAttribute("closedby", "any");
      resetDialog.setAttribute("aria-labelledby", "portico-demo-reset-title");
      resetDialog.innerHTML =
        `<div class="portico-demo-reset-body">` +
        `<h1 id="portico-demo-reset-title" class="portico-demo-reset-title">Reset demo environment?</h1>` +
        `<p class="text-muted" style="margin:0;font-size:13px;line-height:1.45;">` +
        `This restores all workflows, glossary edits, metadata flags, DQ incidents, Envoy runs, ` +
        `audit ledger entries, and walkthrough progress back to the clean golden seed state.` +
        `</p>` +
        `<form method="dialog" class="portico-demo-reset-actions">` +
        `<button type="submit" value="cancel" class="btn btn-sm" autofocus>Cancel</button>` +
        `<button type="submit" value="confirm" class="btn btn-sm portico-btn-danger">Reset to Golden Seed</button>` +
        `</form>` +
        `</div>`;
      document.body.appendChild(resetDialog);

      if (!("closedBy" in HTMLDialogElement.prototype)) {
        const outside = (e, dlg) => {
          const r = dlg.getBoundingClientRect();
          return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        };
        let pressedOutside = false;
        resetDialog.addEventListener("pointerdown", (e) => {
          pressedOutside = outside(e, resetDialog);
        });
        resetDialog.addEventListener("pointerup", (e) => {
          if (pressedOutside && outside(e, resetDialog)) resetDialog.close("");
        });
      }

      resetDialog.addEventListener("close", async () => {
        const choice = resetDialog.returnValue;
        resetDialog.returnValue = "";
        if (choice !== "confirm") return;

        envResetBtn.disabled = true;
        envResetBtn.textContent = "Resetting…";
        try {
          const qs = buildApiQuery(config);
          const res = await fetch(`/api/demo/reset${qs}`, {
            method: "POST",
            headers: buildApiHeaders(config, { "Content-Type": "application/json" }),
          });
          const data = await res.json().catch(() => null);
          if (!res.ok || !data?.ok) {
            showToast(data?.error || `Demo reset failed (HTTP ${res.status})`);
            return;
          }
          try {
            window.localStorage?.removeItem(DEMO_GUIDE_STORAGE_KEY);
            window.sessionStorage?.removeItem(DEMO_GUIDE_STORAGE_KEY);
            window.sessionStorage?.removeItem(scenariosCacheKey);
            for (const key of Object.keys(window.localStorage || {})) {
              if (key.startsWith("portico.demo.") || key.startsWith("portico.notif.")) {
                window.localStorage.removeItem(key);
              }
            }
          } catch {
            // ignore storage errors
          }
          showToast(`Demo reset complete (${data.duration_ms ?? 0} ms) — starting fresh`);
          window.location.assign("/home?principal=jack");
        } catch (err) {
          showToast(`Demo reset failed: ${String(err?.message || err)}`);
        } finally {
          envResetBtn.disabled = false;
          envResetBtn.textContent = "Reset Data";
        }
      });
    }

    envResetBtn.addEventListener("click", () => {
      if (resetDialog instanceof HTMLDialogElement && !resetDialog.open) {
        resetDialog.showModal();
      }
    });
  }

  actTabsEl?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-demo-act]");
    if (!btn) return;
    uiState.actId = btn.getAttribute("data-demo-act") || "";
    uiState.updatedAt = Date.now();
    saveDemoGuideState(uiState);
    syncProgressToServer();
    renderActiveAct();
  });

  stepListEl?.addEventListener("change", (ev) => {
    const cb = ev.target?.closest?.("[data-demo-check]");
    if (!(cb instanceof HTMLInputElement)) return;
    const sid = cb.getAttribute("data-demo-check");
    if (!sid) return;
    if (cb.checked && !uiState.done.includes(sid)) {
      uiState.done.push(sid);
    } else if (!cb.checked) {
      uiState.done = uiState.done.filter((x) => x !== sid);
    }
    uiState.updatedAt = Date.now();
    saveDemoGuideState(uiState);
    syncProgressToServer();
    renderActiveAct();
  });

  stepListEl?.addEventListener("click", (ev) => {
    const link = ev.target?.closest?.("[data-demo-go]");
    if (!link) return;
    uiState.open = true;
    saveDemoGuideState(uiState);
  });

  fbForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const act = currentAct();
    const comment = (fbCommentEl?.value || "").trim();
    if (!act || !comment) {
      showToast("Enter a brief feedback note before saving");
      return;
    }
    if (fbSubmitBtn instanceof HTMLButtonElement) fbSubmitBtn.disabled = true;
    try {
      const qs = buildApiQuery(config);
      const res = await fetch(`/api/demo/feedback${qs}`, {
        method: "POST",
        headers: buildApiHeaders(config, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          act_id: act.id,
          rating: fbRatingEl?.value || "smooth",
          reviewer_name: (fbReviewerEl?.value || "").trim() || undefined,
          active_route: `${window.location.pathname}${window.location.search}`,
          comment,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.ok) {
        showToast(data?.error || `Failed to save feedback (HTTP ${res.status})`);
        return;
      }
      if (data.entry) {
        feedbackEntries = [data.entry, ...feedbackEntries];
        renderFeedbackList();
      }
      if (fbCommentEl) fbCommentEl.value = "";
      const details = document.getElementById("portico-demo-fb-details");
      if (details instanceof HTMLDetailsElement) details.open = true;
      showToast("Stakeholder feedback saved");
    } catch (err) {
      showToast(`Unable to save feedback: ${String(err?.message || err)}`);
    } finally {
      if (fbSubmitBtn instanceof HTMLButtonElement) fbSubmitBtn.disabled = false;
    }
  });

  fbExportBtn?.addEventListener("click", () => {
    const blob = new Blob(
      [
        JSON.stringify(
          {
            exported_at: new Date().toISOString(),
            total: feedbackEntries.length,
            entries: feedbackEntries,
          },
          null,
          2,
        ),
      ],
      { type: "application/json" },
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `portico-demo-feedback-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  window.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && ev.key.toLowerCase() === "g") {
      ev.preventDefault();
      setOpen(drawer.hidden);
    } else if (ev.key === "Escape" && !drawer.hidden) {
      setOpen(false);
    }
  });

  if (uiState.open) {
    setOpen(true);
  }
}
