import { tableFromIPC } from "@portico/apache-arrow";
import {
  subscribeArrow,
  requestArrowPage,
  unsubscribeArrow,
  arrowBusStats,
  isArrowIpcPayload,
} from "@portico/arrow-bus";
import {
  applyDeclarativeFeatureFlags,
  buildApiHeaders,
  buildApiQuery,
  escapeHtml,
  getActivePrincipal,
  getActiveTenant,
  normalizeGovernanceTelemetry,
  renderGovernanceContractsRowsHtml,
  renderSafeMarkdown,
  showToast,
  syncUrlParamsDebounced,
} from "./portico-shell-core.js";

const AUDIT_FALLBACK_POLL_MS = 15_000;
const OPS_FALLBACK_POLL_MS = 15_000;
const OPS_SSE_DEBOUNCE_MS = 250;

/**
 * Wire EdDSA JWT Bearer token toggle (`#jwt-mode-toggle`) with transparent `/api/*` and `/mfe/*`
 * `Authorization: Bearer` header injection and automatic refresh on expiry/401.
 */
export function wireJwtBearerMode(config = {}) {
  const btn = document.getElementById("jwt-mode-toggle");
  if (!btn) return;
  const MODE_KEY = "portico.jwt.bearer.mode";
  const TOKEN_KEY = "portico.jwt.bearer.token";
  const SUB_KEY = "portico.jwt.bearer.sub";
  const origFetch = window.fetch.bind(window);
  let activeToken = null;

  const currentPrincipal = () => getActivePrincipal(config);

  const updateButton = (enabled, kid) => {
    btn.dataset.jwtActive = enabled ? "true" : "false";
    btn.textContent = enabled ? `JWT: Bearer${kid ? ` (${kid})` : ""}` : "JWT: Dev";
    btn.classList.toggle("is-revoked", false);
    btn.style.background = enabled ? "#0f766e" : "";
    btn.style.color = enabled ? "#ffffff" : "";
  };

  const parseJwtParts = (tok) => {
    try {
      const [h, p] = String(tok || "").split(".");
      const dec = (s) => JSON.parse(atob(s.replace(/-/g, "+").replace(/_/g, "/")));
      return { header: dec(h), payload: dec(p) };
    } catch {
      return null;
    }
  };

  const isJwtExpired = (tok) => {
    const parsed = parseJwtParts(tok);
    if (!parsed || typeof parsed.payload?.exp !== "number") return true;
    return parsed.payload.exp <= Math.floor(Date.now() / 1000) + 15;
  };

  const mintForActivePrincipal = async () => {
    const principal = currentPrincipal();
    const res = await origFetch("/api/auth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ principal, alg: "EdDSA" }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    activeToken = data.access_token || null;
    if (activeToken) {
      sessionStorage.setItem(TOKEN_KEY, activeToken);
      sessionStorage.setItem(SUB_KEY, principal);
    }
    const parsed = parseJwtParts(activeToken);
    const kid = parsed?.header?.kid || "EdDSA";
    updateButton(true, kid);
    return activeToken;
  };

  window.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input?.url || "";
    const isPortalApi =
      (url.startsWith("/api/") || url.startsWith("/mfe/")) &&
      !url.startsWith("/api/auth/token");
    const nextInit = { ...(init || {}) };
    const hdrs = new Headers(
      nextInit.headers || (input instanceof Request ? input.headers : undefined),
    );
    if (hdrs.has("X-Portico-No-Bearer")) {
      hdrs.delete("X-Portico-No-Bearer");
      nextInit.headers = hdrs;
      return origFetch(input, nextInit);
    }
    if (activeToken && isPortalApi) {
      if (isJwtExpired(activeToken)) {
        try {
          await mintForActivePrincipal();
        } catch {
          /* fall through */
        }
      }
      if (activeToken && !hdrs.has("Authorization")) {
        hdrs.set("Authorization", `Bearer ${activeToken}`);
      }
      nextInit.headers = hdrs;
      const resp = await origFetch(input, nextInit);
      if (resp.status === 401 && sessionStorage.getItem(MODE_KEY) === "on") {
        try {
          await mintForActivePrincipal();
          if (activeToken) {
            hdrs.set("Authorization", `Bearer ${activeToken}`);
            nextInit.headers = hdrs;
            return origFetch(input, nextInit);
          }
        } catch {
          /* return original 401 */
        }
      }
      return resp;
    }
    return origFetch(input, init);
  };

  if (sessionStorage.getItem(MODE_KEY) === "on") {
    const savedTok = sessionStorage.getItem(TOKEN_KEY);
    const savedSub = sessionStorage.getItem(SUB_KEY);
    if (savedTok && savedSub === currentPrincipal() && !isJwtExpired(savedTok)) {
      activeToken = savedTok;
      const parsed = parseJwtParts(savedTok);
      updateButton(true, parsed?.header?.kid || "EdDSA");
    } else {
      mintForActivePrincipal().catch(() => updateButton(false, ""));
    }
  }

  btn.addEventListener("click", async () => {
    if (activeToken) {
      activeToken = null;
      sessionStorage.setItem(MODE_KEY, "off");
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(SUB_KEY);
      updateButton(false, "");
      showToast("Switched back to Dev principal mode (?principal=)");
    } else {
      try {
        sessionStorage.setItem(MODE_KEY, "on");
        await mintForActivePrincipal();
        showToast(
          `Bearer EdDSA JWT active for ${currentPrincipal()} — API requests now send Authorization: Bearer`,
        );
      } catch (err) {
        sessionStorage.setItem(MODE_KEY, "off");
        updateButton(false, "");
        showToast(`JWT mint failed: ${err?.message || err}`);
      }
    }
  });
}

/**
 * Wire Governor Read-Only "View As" impersonation controls (`#view-as-select`, `#btn-exit-impersonation`).
 */
export function wireImpersonationControls(config = {}) {
  const viewAsSelect = document.getElementById("view-as-select");
  const exitBtn = document.getElementById("btn-exit-impersonation");
  const principal = getActivePrincipal(config);

  viewAsSelect?.addEventListener("change", async () => {
    const target = viewAsSelect.value;
    if (!target) return;
    viewAsSelect.disabled = true;
    try {
      const res = await fetch(`/api/auth/impersonate?principal=${encodeURIComponent(principal)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showToast(data.reason || "Unable to start View As impersonation");
        viewAsSelect.value = "";
        viewAsSelect.disabled = false;
        return;
      }
      showToast(`Viewing portal as ${data.viewing_as_name || target} (READ-ONLY)`);
      window.location.reload();
    } catch {
      viewAsSelect.value = "";
      viewAsSelect.disabled = false;
    }
  });

  exitBtn?.addEventListener("click", async () => {
    exitBtn.disabled = true;
    try {
      const res = await fetch("/api/auth/impersonate", { method: "DELETE" });
      const data = await res.json().catch(() => ({}));
      const restored = data.restored_principal || principal;
      const u = new URL(window.location.href);
      if (restored) u.searchParams.set("principal", restored);
      else u.searchParams.delete("principal");
      window.location.href = u.toString();
    } catch {
      exitBtn.disabled = false;
    }
  });
}

/**
 * Wire Platform Inspector diagnostics (`#portico-kernel-inspector`): Arrow WS dedup probe,
 * MCP tool probes, Kernel status & outbox relay, and BFF HMAC/JWT trust probe.
 */
export function wirePlatformInspector(config = {}) {
  const root = document.getElementById("portico-kernel-inspector");
  if (!root) return;

  const principal = getActivePrincipal(config, root);
  const output = document.getElementById("portico-inspector-output");
  const pills = document.getElementById("portico-inspector-pills");
  const decoder = new TextDecoder();
  const devDefaults = config.devHarnessDefaults || {};

  const renderPills = (items) => {
    if (!pills) return;
    pills.replaceChildren();
    for (const item of items) {
      const span = document.createElement("span");
      span.className = `pill ${item.cls || ""}`.trim();
      span.textContent = item.label;
      pills.appendChild(span);
    }
  };

  const setOutput = (data) => {
    if (!output) return;
    output.textContent = typeof data === "string" ? data : JSON.stringify(data, null, 2);
  };

  document.getElementById("btn-arrow-dedup")?.addEventListener("click", async () => {
    try {
      const ticketEndpoint =
        root.dataset.arrowTicketEndpoint || devDefaults.arrowTicketEndpoint || "";
      const wsEndpoint = root.dataset.arrowWsEndpoint || devDefaults.arrowWsEndpoint || "";
      if (!ticketEndpoint || !wsEndpoint) {
        renderPills([{ label: "Arrow Endpoint Unconfigured", cls: "pill-warning" }]);
        setOutput(
          "Configure devHarnessDefaults.arrowTicketEndpoint and devHarnessDefaults.arrowWsEndpoint in #portico-shell-config.",
        );
        return;
      }

      setOutput(`Fetching signed Paged wire ticket from ${ticketEndpoint}…`);
      const sep = ticketEndpoint.includes("?") ? "&" : "?";
      const res = await fetch(`${ticketEndpoint}${sep}principal=${encodeURIComponent(principal)}`);
      const data = await res.json();
      const cap = data.capabilities?.table;
      if (!cap || cap.status !== "granted" || !cap.token) {
        renderPills([
          { label: `Ticket: ${cap?.code || "DENIED"}`, cls: "pill-danger" },
          { label: `Principal: ${principal}`, cls: "pill-warning" },
        ]);
        setOutput({
          stage: "ticket_denied",
          principal,
          code: cap?.code || data.error_code,
          reason: cap?.reason || data.error_reason,
        });
        return;
      }

      const spec = {
        endpoint: wsEndpoint,
        mode: "paged",
        ticket: cap.token,
      };

      const log = {
        principal,
        endpoint: spec.endpoint,
        mode: spec.mode,
        sub1Frames: [],
        sub2Frames: [],
        statsWhileActive: null,
        pageResponse: null,
        statsAfterClose: null,
      };

      let sub1 = null;
      let sub2 = null;
      let schemaBytes = null;

      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Arrow WS probe timed out")), 4000);
        const finish = (err) => {
          clearTimeout(timer);
          unsubscribeArrow(sub1);
          unsubscribeArrow(sub2);
          log.statsAfterClose = arrowBusStats();
          if (err) reject(err);
          else resolve();
        };

        sub1 = subscribeArrow(
          spec,
          (frame) => {
            log.sub1Frames.push({
              kind: frame.kind,
              op: frame.op || null,
              bytes: frame.payload.byteLength,
              arrowIpcMagic: isArrowIpcPayload(frame.payload),
            });
            if (frame.kind === "schema" && !sub2) {
              schemaBytes = frame.payload;
              sub2 = subscribeArrow(
                spec,
                (f2) => {
                  log.sub2Frames.push({
                    kind: f2.kind,
                    op: f2.op || null,
                    bytes: f2.payload.byteLength,
                    arrowIpcMagic: isArrowIpcPayload(f2.payload),
                  });
                },
                (err) => finish(new Error(err.message)),
              );
              log.statsWhileActive = arrowBusStats();
              requestArrowPage(sub2, 0, 3, (pageFrame) => {
                if (isArrowIpcPayload(pageFrame.payload) && schemaBytes) {
                  const table = tableFromIPC([schemaBytes, pageFrame.payload]);
                  const cols = table.schema.fields.map((f) => `${f.name}:${String(f.type)}`);
                  log.pageResponse = {
                    protocol: "apache-arrow-ipc-v1",
                    arrowIpcMagic: true,
                    reqId: pageFrame.reqId,
                    rowsReturned: table.numRows,
                    columns: table.schema.fields.map((f) => f.name),
                    arrowFieldTypes: cols,
                  };
                } else {
                  const decoded = JSON.parse(decoder.decode(pageFrame.payload));
                  log.pageResponse = {
                    protocol: "json-fallback",
                    arrowIpcMagic: false,
                    reqId: pageFrame.reqId,
                    rowsReturned: decoded.rows?.length ?? 0,
                    total: decoded.total,
                    columns: decoded.rows?.[0] ? Object.keys(decoded.rows[0]) : [],
                  };
                }
                finish();
              });
            }
          },
          (err) => finish(new Error(`${err.code || "ERR_WS"}: ${err.message}`)),
        );
      });

      const active = log.statsWhileActive || { activeConnections: 0, totalSubscribers: 0 };
      const after = log.statsAfterClose || { activeConnections: 0, totalSubscribers: 0 };
      renderPills([
        {
          label: log.pageResponse?.arrowIpcMagic ? "Apache Arrow IPC (0xFFFFFFFF)" : "JSON Frame",
          cls: "pill-success",
        },
        { label: `Active WS: ${active.activeConnections} (deduped)`, cls: "pill-success" },
        { label: `Subscribers: ${active.totalSubscribers}`, cls: "pill-primary" },
        {
          label: `0x04 Page reqId=${log.pageResponse?.reqId} (${log.pageResponse?.rowsReturned} rows)`,
          cls: "pill-accent",
        },
        { label: `After close WS: ${after.activeConnections}`, cls: "" },
      ]);
      setOutput(log);
    } catch (err) {
      renderPills([{ label: "WS Probe Failed", cls: "pill-danger" }]);
      setOutput(String(err?.message ?? err));
    }
  });

  document.getElementById("btn-mcp-list")?.addEventListener("click", async () => {
    const res = await fetch("/api/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: { principal },
      }),
    });
    const data = await res.json();
    const tools = data.result?.tools || [];
    renderPills([
      {
        label: `MCP tools/list: ${tools.length} visible`,
        cls: tools.length > 0 ? "pill-success" : "pill-danger",
      },
      ...tools.map((t) => ({
        label: `${t.name}${t.require_human_approval ? " (HITL)" : ""}`,
        cls: t.require_human_approval ? "pill-warning" : "pill-primary",
      })),
    ]);
    setOutput(data);
  });

  const callMcp = async (name, args) => {
    const res = await fetch("/api/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: Date.now(),
        method: "tools/call",
        params: { principal, name, arguments: args, has_human_approval: false },
      }),
    });
    const data = await res.json();
    if (data.error) {
      const porticoCode = data.error.data?.portico_code || `RPC_${data.error.code}`;
      renderPills([
        { label: `MCP ${name}`, cls: "pill-primary" },
        { label: porticoCode, cls: porticoCode.includes("REVOKED") ? "pill-danger" : "pill-warning" },
      ]);
    } else {
      renderPills([
        { label: `MCP ${name}: OK`, cls: "pill-success" },
        { label: `Audit Seq #${data.result?.audit_sequence ?? "?"}`, cls: "pill-accent" },
      ]);
    }
    setOutput(data);
  };

  const parseJsonSafe = (raw, fallback = {}) => {
    try {
      return typeof raw === "string" ? JSON.parse(raw) : raw || fallback;
    } catch {
      return fallback;
    }
  };

  const queryBtn = document.getElementById("btn-mcp-query");
  queryBtn?.addEventListener("click", () => {
    const tool = queryBtn.dataset.mcpTool || devDefaults.mcpTool || "query_paged";
    const args = parseJsonSafe(queryBtn.dataset.mcpArgs || devDefaults.mcpArgs, {});
    callMcp(tool, args);
  });

  const exportBtn = document.getElementById("btn-mcp-export");
  exportBtn?.addEventListener("click", () => {
    const tool = exportBtn.dataset.mcpTool || devDefaults.mcpExportTool || "export";
    const args = parseJsonSafe(exportBtn.dataset.mcpArgs || devDefaults.mcpExportArgs, {
      dataset: config.defaultExportDataset || "dataset",
    });
    callMcp(tool, args);
  });

  document.getElementById("btn-kernel-status")?.addEventListener("click", async () => {
    const res = await fetch(`/api/kernel?principal=${encodeURIComponent(principal)}`);
    const data = await res.json();
    const backendPills = (data.backends || []).map((b) => ({
      label: `${b.store}: ${b.driver}`,
      cls: b.healthy ? "pill-success" : "pill-warning",
    }));
    renderPills([
      { label: `Capabilities: ${data.registered_slices}`, cls: "pill-primary" },
      ...backendPills,
      { label: `Outbox Pending: ${data.outbox_relay?.pending_count ?? 0}`, cls: "pill-accent" },
      { label: `Relayed: ${data.outbox_relay?.total_delivered ?? 0}`, cls: "" },
    ]);
    setOutput(data);
  });

  document.getElementById("btn-kernel-relay")?.addEventListener("click", async () => {
    const res = await fetch("/api/kernel/relay", { method: "POST" });
    const data = await res.json();
    renderPills([
      { label: `Batch Relayed: ${data.batch?.total_delivered ?? 0}`, cls: "pill-success" },
      { label: `Kafka: ${data.metrics?.kafka_delivered ?? 0}`, cls: "pill-primary" },
      { label: `Search Upserts: ${data.metrics?.search_upserted ?? 0}`, cls: "pill-accent" },
      { label: `Pending: ${data.metrics?.pending_count ?? 0}`, cls: "" },
    ]);
    setOutput(data);
  });

  document.getElementById("btn-trust-probe")?.addEventListener("click", async () => {
    setOutput(
      "Probing token verification and gateway signing enforcement across platform capabilities...",
    );
    const mintRes = await fetch("/api/auth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ principal }),
    });
    const mintData = await mintRes.json();
    const token = mintData.access_token || "";

    const probeRes = await fetch("/api/kernel/trust-probe", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    const probeData = await probeRes.json();

    const forgedRes = await fetch("/api/kernel", {
      headers: { Authorization: "Bearer forged.jwt.signature" },
    });

    const slicePills = (probeData.bff_hmac?.slices || []).map((s) => {
      const ok = s.unsigned_blocked_401 && (s.signed_status == null || s.signed_accepted_200);
      const codeSummary =
        s.signed_status != null
          ? `${s.unsigned_status ?? "err"}/${s.signed_status}`
          : `${s.unsigned_status ?? "err"}`;
      return {
        label: `${s.slice_id} (${s.runtime}): ${codeSummary}`,
        cls: ok ? "pill-success" : "pill-warning",
      };
    });

    renderPills([
      {
        label: `JWT HS256 (${probeData.auth_source || "?"}): ${probeData.jwt?.roundtrip_ok ? "OK" : "FAIL"}`,
        cls: probeData.jwt?.roundtrip_ok ? "pill-success" : "pill-danger",
      },
      {
        label: `Forged JWT: HTTP ${forgedRes.status}`,
        cls: forgedRes.status === 401 ? "pill-success" : "pill-danger",
      },
      ...slicePills,
      {
        label: `Audit Sink: ${probeData.audit_sink?.persisted_count ?? 0}`,
        cls: "pill-accent",
      },
    ]);
    setOutput({
      minted: { sub: mintData.sub, roles: mintData.roles, alg: mintData.alg },
      forged_bearer_status: forgedRes.status,
      trust_probe: probeData,
    });
  });
}

/**
 * Wire Audit Live Console (`#portico-audit-console`): SHA-256 chain badge (`#audit-chain-pill`),
 * live polling, KPI counters, and correlated trace hop drawer (`#portico-trace-drawer`).
 */
export function wireAuditLiveConsole(config = {}) {
  const root = document.getElementById("portico-audit-console");
  if (!root) return;

  const toggleBtn = document.getElementById("audit-live-toggle");
  const chainPill = document.getElementById("audit-chain-pill");
  const refreshAuditChainBadge = async () => {
    if (!chainPill) return;
    try {
      const res = await fetch("/api/audit/verify", { cache: "no-store" });
      if (!res.ok) return;
      const d = await res.json();
      if (d.valid) {
        const headShort = String(d.head_hash || "").slice(0, 10);
        chainPill.className = "pill pill-success mono";
        chainPill.textContent = `SHA-256 CHAIN VERIFIED (${d.checked_records} · ${headShort}…)`;
      } else {
        chainPill.className = "pill pill-danger mono";
        chainPill.textContent = `CHAIN TAMPER AT #${d.first_broken_sequence}`;
      }
    } catch {
      /* ignore */
    }
  };
  refreshAuditChainBadge();

  const drawer = document.getElementById("portico-trace-drawer");
  const drawerId = document.getElementById("portico-trace-drawer-id");
  const drawerHops = document.getElementById("portico-trace-drawer-hops");
  const drawerBody = document.getElementById("portico-trace-drawer-body");
  const drawerFilterLink = document.getElementById("portico-trace-drawer-filter-link");
  const drawerCsvLink = document.getElementById("portico-trace-drawer-csv-link");
  const drawerClose = document.getElementById("portico-trace-drawer-close");

  const principal = getActivePrincipal(config, root);
  let liveEnabled = true;
  let inflight = false;

  const decisionClass = (d) => {
    if (d === "allow") return "pill pill-success";
    if (d === "revoked") return "pill pill-danger";
    return "pill pill-warning";
  };

  const getActiveAuditState = () => {
    const region = document.getElementById("portico-audit-ledger-region") || root;
    return {
      latestSeq: Number(region.dataset.latestSeq || "0") || 0,
      decision: region.dataset.filterDecision || "",
      actor: region.dataset.filterActor || "",
      action: region.dataset.filterAction || "",
      trace_id: region.dataset.filterTrace || "",
    };
  };

  // Live audit polling morphs `#portico-audit-ledger-region` from pure-Roc `AuditViews.roc`
  // (`GET /api/audit/fragments/ledger`) whenever new entries arrive — zero JS row HTML duplication.
  const pollNewEntries = async () => {
    if (!liveEnabled || inflight || document.visibilityState === "hidden") return;
    inflight = true;
    try {
      const st = getActiveAuditState();
      const qs = new URLSearchParams();
      qs.set("after_seq", String(st.latestSeq));
      if (st.decision) qs.set("decision", st.decision);
      if (st.actor) qs.set("actor", st.actor);
      if (st.action) qs.set("action", st.action);
      if (st.trace_id) qs.set("trace_id", st.trace_id);
      const res = await fetch(`/api/audit?${qs.toString()}`, { cache: "no-store" });
      if (!res.ok) return;
      const items = await res.json();
      if (!Array.isArray(items) || items.length === 0) return;

      const fragQs = new URLSearchParams();
      fragQs.set("principal", principal);
      if (st.decision) fragQs.set("decision", st.decision);
      if (st.actor) fragQs.set("actor", st.actor);
      if (st.action) fragQs.set("action", st.action);
      if (st.trace_id) fragQs.set("trace_id", st.trace_id);
      if (window.porticoHypermedia?.morphUrl) {
        await window.porticoHypermedia.morphUrl(
          `/api/audit/fragments/ledger?${fragQs.toString()}`,
          "#portico-audit-ledger-region",
        );
      }
      refreshAuditChainBadge();
    } catch {
      /* ignore transient poll error */
    } finally {
      inflight = false;
    }
  };

  toggleBtn?.addEventListener("click", () => {
    liveEnabled = !liveEnabled;
    toggleBtn.dataset.live = String(liveEnabled);
    toggleBtn.textContent = liveEnabled ? "LIVE STREAM: ON" : "LIVE STREAM: PAUSED";
    toggleBtn.classList.toggle("pill-success", liveEnabled);
    toggleBtn.classList.toggle("pill-warning", !liveEnabled);
    if (liveEnabled) pollNewEntries();
  });

  const openTraceDrawer = async (tid) => {
    if (!drawer || !tid) return;
    drawer.removeAttribute("hidden");
    syncUrlParamsDebounced({ inspect_trace: tid }, 60);
    if (drawerId) drawerId.textContent = tid;
    if (drawerFilterLink) {
      drawerFilterLink.href = `/audit?principal=${encodeURIComponent(principal)}&trace_id=${encodeURIComponent(tid)}`;
    }
    if (drawerCsvLink) {
      drawerCsvLink.href = `/api/audit?trace_id=${encodeURIComponent(tid)}&format=csv`;
    }
    if (drawerBody) drawerBody.textContent = "Loading trace hops…";
    try {
      if (window.porticoHypermedia?.morphUrl) {
        await window.porticoHypermedia.morphUrl(
          `/api/audit/fragments/trace?principal=${encodeURIComponent(principal)}&trace_id=${encodeURIComponent(tid)}`,
          "#portico-trace-drawer-body",
        );
        const hopCount = Number(
          document.getElementById("portico-trace-drawer-body")?.getAttribute("data-hop-count") || "0",
        );
        if (drawerHops) drawerHops.textContent = `${hopCount} hop${hopCount === 1 ? "" : "s"}`;
      }
    } catch {
      if (drawerBody) drawerBody.textContent = "Failed loading trace hops.";
    }
  };

  root.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-inspect-trace]");
    if (btn) {
      const tid = btn.getAttribute("data-inspect-trace");
      if (tid) openTraceDrawer(tid);
    }
  });
  drawerClose?.addEventListener("click", () => {
    drawer?.setAttribute("hidden", "");
    syncUrlParamsDebounced({ inspect_trace: null }, 60);
  });
  const initialInspectTrace = new URLSearchParams(window.location.search).get("inspect_trace");
  if (initialInspectTrace) {
    openTraceDrawer(initialInspectTrace);
  }
  window.addEventListener("portico.event.v1.audit_updated", () => pollNewEntries());
  window.addEventListener("portico.event.v1.revocation_changed", () => pollNewEntries());
  // Live SSE drives immediate audit refreshes; keep a slow fallback safety sync.
  setInterval(pollNewEntries, AUDIT_FALLBACK_POLL_MS);
}

/**
 * Wire Ops & Telemetry Console (`#portico-ops-console`): live KPIs, sparklines, JWKS rotation,
 * HttpOnly session login/logout, Canary widget rings, OTLP spans, OIDC PKCE S256 & Step-Up MFA.
 */
export function wireOpsConsole(config = {}) {
  const root = document.getElementById("portico-ops-console");
  if (!root) return;

  const principal = getActivePrincipal(config, root);
  const httpEl = document.getElementById("ops-kpi-http");
  const cedarEl = document.getElementById("ops-kpi-cedar");
  const policiesEl = document.getElementById("ops-kpi-policies");
  const parquetEl = document.getElementById("ops-kpi-parquet");
  const arrowEl = document.getElementById("ops-kpi-arrow");
  const wsEl = document.getElementById("ops-kpi-ws");
  const outboxEl = document.getElementById("ops-kpi-outbox");
  const backendsEl = document.getElementById("ops-backends-pills");
  const activeKidEl = document.getElementById("ops-active-kid");
  const jwksBody = document.getElementById("ops-jwks-body");
  const rotateBtn = document.getElementById("btn-rotate-ed25519");
  const rotateBanner = document.getElementById("ops-rotation-banner");
  const replayProjBtn = document.getElementById("btn-ops-replay-projections");
  const replayProjBanner = document.getElementById("ops-replay-banner");
  const refreshBtn = document.getElementById("ops-refresh-btn");
  const sparkHttp = document.getElementById("ops-spark-http");
  const sparkParquet = document.getElementById("ops-spark-parquet");
  const sessionLoginBtn = document.getElementById("btn-session-login");
  const sessionLogoutBtn = document.getElementById("btn-session-logout");
  const sessionBanner = document.getElementById("ops-session-banner");

  const httpHistory = [];
  const parquetHistory = [];
  let prevHttp = null;
  let prevParquet = null;

  const renderSpark = (svg, series, stroke) => {
    if (!svg || series.length === 0) return;
    const maxV = Math.max(...series, 1);
    const n = Math.max(series.length - 1, 1);
    const pts = series.map((v, i) => {
      const x = Math.round((i / n) * 176) + 2;
      const y = 30 - Math.round((v / maxV) * 24);
      return `${x} ${y}`;
    });
    const path = `M ${pts.join(" L ")}`;
    const area = `M 2 32 L ${pts.join(" L ")} L 178 32 Z`;
    svg.innerHTML = `<path d="${area}" fill="${stroke}" fill-opacity="0.14"></path><path d="${path}" fill="none" stroke="${stroke}" stroke-width="2"></path>`;
  };

  const resolveServiceMetrics = (summary) => {
    if (config.opsServiceMetricsKey && summary?.[config.opsServiceMetricsKey]) {
      return { key: config.opsServiceMetricsKey, data: summary[config.opsServiceMetricsKey] };
    }
    for (const [k, v] of Object.entries(summary || {})) {
      if (v && typeof v === "object" && !Array.isArray(v) && "page_queries" in v) {
        return { key: k, data: v };
      }
    }
    return { key: "query_service", data: summary?.query_service || {} };
  };

  const formatCycleDuration = (rawSecs) => {
    if (rawSecs === null || rawSecs === undefined || rawSecs === "") return "-";
    const num = Number(rawSecs);
    if (!Number.isFinite(num) || num < 0) return "-";
    const total = Math.round(num);
    if (total === 0) return "0s";
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const mins = Math.floor((total % 3600) / 60);
    const secs = total % 60;
    if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
    if (hours > 0) return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
    if (mins > 0) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
    return `${secs}s`;
  };

  const renderGovernanceTelemetry = (gov) => {
    const summaryPill = document.getElementById("ops-gov-summary-pill");
    const contractsEl = document.getElementById("ops-gov-contracts");
    const driftEl = document.getElementById("ops-gov-drift");
    const dqEl = document.getElementById("ops-gov-dq");
    const productsEl = document.getElementById("ops-gov-products");
    const subsEl = document.getElementById("ops-gov-subs");
    const contractsBody = document.getElementById("ops-gov-contracts-body");

    const vm = normalizeGovernanceTelemetry(gov);
    if (summaryPill) {
      summaryPill.className = vm.pillClass;
      summaryPill.textContent = vm.pillText;
    }
    if (contractsEl) contractsEl.textContent = vm.activeContractsText;
    if (driftEl) driftEl.textContent = vm.criticalDriftText;
    if (dqEl) dqEl.textContent = vm.avgDqText;
    if (productsEl) productsEl.textContent = vm.dataProductsText;
    if (subsEl) subsEl.textContent = vm.subscriptionsText;
    if (contractsBody) {
      contractsBody.innerHTML = renderGovernanceContractsRowsHtml(vm.contracts, vm.available);
    }
  };

  const renderWorkflowTelemetry = (wf) => {
    const summaryPill = document.getElementById("ops-wf-summary-pill");
    const slaPctEl = document.getElementById("ops-wf-sla-pct");
    const activeEl = document.getElementById("ops-wf-active");
    const escalatedEl = document.getElementById("ops-wf-escalated");
    const timersEl = document.getElementById("ops-wf-timers");
    const cycleEl = document.getElementById("ops-wf-cycle");
    const roleLoadBody = document.getElementById("ops-wf-role-load");
    const bottlenecksBody = document.getElementById("ops-wf-bottlenecks");

    if (!wf || typeof wf !== "object") {
      if (summaryPill) summaryPill.textContent = "workflows: -";
      if (slaPctEl) slaPctEl.textContent = "-";
      if (activeEl) activeEl.textContent = "-";
      if (escalatedEl) escalatedEl.textContent = "-";
      if (timersEl) timersEl.textContent = "-";
      if (cycleEl) cycleEl.textContent = "-";
      if (roleLoadBody) {
        roleLoadBody.innerHTML = `<tr><td colspan="4" class="text-muted">Workflow telemetry unavailable.</td></tr>`;
      }
      if (bottlenecksBody) {
        bottlenecksBody.innerHTML = `<tr><td colspan="4" class="text-muted">Workflow telemetry unavailable.</td></tr>`;
      }
      return;
    }

    const inst = wf.instances && typeof wf.instances === "object" ? wf.instances : {};
    const tasks = wf.tasks && typeof wf.tasks === "object" ? wf.tasks : {};
    const sla = wf.sla && typeof wf.sla === "object" ? wf.sla : {};

    if (summaryPill) {
      const defs = Number(wf.definitions_count ?? 0);
      const totalInst = Number(inst.total ?? 0);
      const tenantPart = wf.tenant_id ? ` · ${wf.tenant_id}` : "";
      summaryPill.textContent = `defs: ${defs} · instances: ${totalInst}${tenantPart}`;
    }
    if (slaPctEl) {
      const pct = Number(sla.sla_attainment_pct);
      slaPctEl.textContent =
        sla.sla_attainment_pct !== null &&
        sla.sla_attainment_pct !== undefined &&
        Number.isFinite(pct)
          ? `${pct.toFixed(1)}%`
          : "-";
    }
    if (activeEl) {
      const activeCnt = Number(inst.active ?? 0);
      const waitingCnt = Number(inst.waiting ?? 0);
      activeEl.textContent = `${activeCnt} / ${waitingCnt}`;
    }
    if (escalatedEl) {
      const openTotal = Number(
        tasks.total_active ?? Number(tasks.open ?? 0) + Number(tasks.claimed ?? 0) + Number(tasks.escalated ?? 0),
      );
      const escCnt = Number(tasks.escalated ?? 0);
      escalatedEl.textContent = `${openTotal} / ${escCnt}`;
    }
    if (timersEl) {
      timersEl.textContent = String(Number(sla.pending_timers ?? 0));
    }
    if (cycleEl) {
      cycleEl.textContent = formatCycleDuration(sla.avg_cycle_secs);
    }

    if (roleLoadBody && window.porticoHypermedia?.morphUrl) {
      window.porticoHypermedia.morphUrl(
        `/api/ops/fragments/wf-role-load?principal=${encodeURIComponent(principal)}`,
        "#ops-wf-role-load",
      );
    }

    if (bottlenecksBody && window.porticoHypermedia?.morphUrl) {
      window.porticoHypermedia.morphUrl(
        `/api/ops/fragments/wf-bottlenecks?principal=${encodeURIComponent(principal)}`,
        "#ops-wf-bottlenecks",
      );
    }
  };

  const refresh = async () => {
    if (document.visibilityState === "hidden") return;
    try {
      const qTenant = new URLSearchParams(window.location.search).get("tenant");
      const activeTenant =
        (qTenant && qTenant.trim()) ||
        document.documentElement?.dataset?.tenant ||
        document.documentElement?.dataset?.tenantId ||
        config.defaultTenant ||
        "production";
      const summaryParams = new URLSearchParams();
      if (principal) summaryParams.set("principal", principal);
      if (activeTenant && activeTenant !== "production") summaryParams.set("tenant", activeTenant);
      const res = await fetch(`/api/ops/summary?${summaryParams.toString()}`, {
        cache: "no-store",
        headers: activeTenant ? { "X-Portico-Tenant": activeTenant } : undefined,
      });
      if (!res.ok) return;
      const d = await res.json();
      const p = d.portal || {};
      const { key: svcKey, data: t } = resolveServiceMetrics(d);
      const j = d.jwks || {};
      renderGovernanceTelemetry(d.governance_telemetry ?? d.extra?.governance_telemetry);
      renderWorkflowTelemetry(d.workflows);

      const totalHttp = Number(p.http_requests || 0);
      const totalProxy = Number(p.proxy_requests || 0);
      const totalParquetQ =
        Number(t.page_queries || 0) + Number(t.locate_queries || 0) + Number(t.export_queries || 0);
      const deltaHttp = prevHttp === null ? 1 : Math.max(0, totalHttp - prevHttp);
      const deltaParquet =
        prevParquet === null ? totalParquetQ : Math.max(0, totalParquetQ - prevParquet);
      prevHttp = totalHttp;
      prevParquet = totalParquetQ;

      httpHistory.push(deltaHttp);
      if (httpHistory.length > 20) httpHistory.shift();
      parquetHistory.push(deltaParquet);
      if (parquetHistory.length > 20) parquetHistory.shift();

      if (httpEl) httpEl.textContent = `${totalHttp} / ${totalProxy}`;
      if (cedarEl) {
        cedarEl.textContent = `${p.audit_allow ?? 0} / ${p.audit_deny ?? 0} / ${p.audit_revoked ?? 0}`;
      }
      if (policiesEl) {
        policiesEl.textContent = `${p.registered_slices ?? 0} capabilities · ${p.cedar_policies ?? 0} policy rules`;
      }
      if (parquetEl) {
        const avgMs =
          totalParquetQ > 0 ? (Number(t.query_duration_ms_sum || 0) / totalParquetQ).toFixed(1) : "0.0";
        parquetEl.textContent = `${totalParquetQ} q (${avgMs}ms avg)`;
      }
      if (arrowEl) {
        const bytes = Number(t.arrow_bytes_sent || 0);
        const kb = (bytes / 1024).toFixed(1);
        const frames = Number(t.arrow_frames_sent ?? 0);
        const frameWord = frames === 1 ? "frame" : "frames";
        const detailTip = `${kb} KB (${bytes.toLocaleString()} bytes) streamed across ${frames.toLocaleString()} binary Apache Arrow IPC WebSocket ${frameWord} (0x00 Schema, 0x01 Initial/Add, 0x02 Upsert, 0x04 Page)`;
        arrowEl.textContent = `${kb} KB (${frames} ${frameWord})`;
        arrowEl.title = detailTip;
        arrowEl.setAttribute("aria-label", `Arrow IPC Throughput: ${detailTip}`);
      }
      if (wsEl) {
        const svcName = t.service_name || svcKey.replace(/_/g, "-");
        wsEl.textContent = t.reachable
          ? `Active WS: ${t.active_ws_streams ?? 0} · ${(Number(t.dataset_rows || 0) / 1e6).toFixed(1)}M rows`
          : `${svcName} offline`;
      }
      if (outboxEl) {
        outboxEl.textContent = `${p.outbox_delivered ?? 0} sent · ${p.outbox_pending ?? 0} pend`;
      }
      if (backendsEl && window.porticoHypermedia?.morphUrl) {
        window.porticoHypermedia.morphUrl(
          `/api/ops/fragments/backends?principal=${encodeURIComponent(principal)}`,
          "#ops-backends-pills",
        );
      }
      renderSpark(sparkHttp, httpHistory, "#0284c7");
      renderSpark(sparkParquet, parquetHistory, "#16a34a");
      if (jwksBody && window.porticoHypermedia?.morphUrl) {
        window.porticoHypermedia.morphUrl(
          `/api/ops/fragments/jwks?principal=${encodeURIComponent(principal)}`,
          "#ops-jwks-body",
        );
      }

      const sh = d.slot_health || {};
      const tr = sh.transitions || {};
      const slotCountersEl = document.getElementById("ops-slot-counters");
      const slotBodyEl = document.getElementById("ops-slot-health-body");
      if (slotCountersEl) {
        slotCountersEl.textContent = `failed: ${tr.failed ?? 0} · degraded: ${tr.degraded ?? 0} · recovered: ${tr.healthy ?? 0} · active unhealthy: ${sh.active_unhealthy ?? 0}`;
      }
      if (slotBodyEl && window.porticoHypermedia?.morphUrl) {
        window.porticoHypermedia.morphUrl(
          `/api/ops/fragments/slot-health?principal=${encodeURIComponent(principal)}`,
          "#ops-slot-health-body",
        );
      }

      const rum = d.rum || {};
      const rumSummaryEl = document.getElementById("ops-rum-summary");
      const rumBodyEl = document.getElementById("ops-rum-body");
      const rumWidgets = Array.isArray(rum.widgets) ? rum.widgets : [];
      if (rumSummaryEl) {
        rumSummaryEl.textContent = `events: ${rum.total_events ?? 0} · widgets: ${rumWidgets.length}`;
      }
      if (rumBodyEl && window.porticoHypermedia?.morphUrl) {
        window.porticoHypermedia.morphUrl(
          `/api/ops/fragments/rum?principal=${encodeURIComponent(principal)}`,
          "#ops-rum-body",
        );
      }

      const opsChainPill = document.getElementById("ops-audit-chain-pill");
      if (opsChainPill && typeof p.audit_chain_valid === "boolean") {
        const shortHash = String(p.audit_head_hash || "").slice(0, 10);
        opsChainPill.className = p.audit_chain_valid
          ? "pill pill-success mono"
          : "pill pill-danger mono";
        opsChainPill.textContent = p.audit_chain_valid
          ? `SHA-256 CHAIN VERIFIED · ${shortHash}…`
          : "AUDIT CHAIN TAMPERED";
      }

      const canaryList = Array.isArray(d.canary_widgets) ? d.canary_widgets : [];
      const canarySummary = document.getElementById("ops-canary-summary");
      const canaryBody = document.getElementById("ops-canary-body");
      if (canarySummary) {
        const activeCanary = canaryList.filter((w) => w.active_ring === "canary").length;
        canarySummary.textContent = `canary active: ${activeCanary} / ${canaryList.length}`;
      }
      if (canaryBody && window.porticoHypermedia?.morphUrl) {
        window.porticoHypermedia.morphUrl(
          `/api/ops/fragments/canary?principal=${encodeURIComponent(principal)}`,
          "#ops-canary-body",
        );
      }

      const otlpBody = document.getElementById("ops-otlp-body");
      const otlpSummary = document.getElementById("ops-otlp-summary");
      if (otlpBody) {
        if (window.porticoHypermedia?.morphUrl) {
          window.porticoHypermedia.morphUrl(
            `/api/ops/fragments/otlp?principal=${encodeURIComponent(principal)}`,
            "#ops-otlp-body",
          );
        }
        fetch("/api/telemetry/otlp", { cache: "no-store" })
          .then((r) => (r.ok ? r.json() : null))
          .then((od) => {
            if (od && otlpSummary) otlpSummary.textContent = `spans: ${od.total_recorded ?? 0}`;
          })
          .catch(() => {});
      }
    } catch {
      /* ignore transient fetch error */
    }
  };

  document.getElementById("ops-canary-body")?.addEventListener("click", async (ev) => {
    const btn = ev.target?.closest?.("[data-canary-widget]");
    if (!btn) return;
    const widgetId = btn.getAttribute("data-canary-widget");
    const ring = btn.getAttribute("data-canary-ring");
    btn.disabled = true;
    try {
      const res = await fetch(`/api/registry/canary?principal=${encodeURIComponent(principal)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          widget_id: widgetId,
          ring,
          canary_percent: ring === "canary" ? 25 : 0,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        showToast(`Widget ${widgetId} switched to ${ring.toUpperCase()} ring`);
        refresh();
      } else {
        showToast(data.reason || "Canary ring change denied (Governor required)");
      }
    } finally {
      btn.disabled = false;
    }
  });

  window.addEventListener("portico:canary-rolled-back", () => refresh());
  window.addEventListener("portico.event.v1.workflow_updated", () => refresh());

  const pkceBtn = document.getElementById("btn-pkce-demo-login");
  const stepUpBtn = document.getElementById("btn-step-up-elevate");
  pkceBtn?.addEventListener("click", async () => {
    try {
      const bytes = new Uint8Array(32);
      crypto.getRandomValues(bytes);
      const b64url = (buf) =>
        btoa(String.fromCharCode(...new Uint8Array(buf)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");
      const verifier = b64url(bytes) + b64url(bytes).slice(0, 16);
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      const challenge = b64url(digest);
      const res = await fetch("/api/auth/pkce/demo-exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code_verifier: verifier,
          code_challenge: challenge,
          principal,
          tenant_id: getActiveTenant(config),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        if (sessionBanner) {
          sessionBanner.hidden = false;
          sessionBanner.innerHTML = `<span class="pill pill-success mono">OIDC PKCE S256 VERIFIED</span> principal=<strong>${escapeHtml(data.principal)}</strong> · tenant=<code>${escapeHtml(data.tenant_id)}</code> · alg=<strong>${escapeHtml(data.alg)}</strong> · expires in ${Number(data.expires_in || 3600)}s`;
        }
        window.dispatchEvent(
          new CustomEvent("portico:session-expires-at", { detail: { expiresAt: data.expires_at } }),
        );
        showToast(`OIDC PKCE S256 session minted (${data.alg})`);
      } else {
        showToast(data.reason || "PKCE S256 login failed");
      }
    } catch {
      showToast("PKCE S256 login error");
    }
  });

  stepUpBtn?.addEventListener("click", async () => {
    try {
      const res = await fetch(`/api/auth/step-up?principal=${encodeURIComponent(principal)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          factor: "webauthn-passkey",
          reason: "Governor ops step-up elevation",
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        if (sessionBanner) {
          sessionBanner.hidden = false;
          sessionBanner.innerHTML = `<span class="pill pill-warning mono">STEP-UP MFA ACTIVE</span> principal=<strong>${escapeHtml(data.principal)}</strong> · factor=<code>${escapeHtml(data.factor)}</code> · elevated for <strong>${Number(data.ttl_secs || 120)}s</strong> (audit #${Number(data.audit_sequence || 0)})`;
        }
        showToast(`Step-Up MFA elevated for ${data.ttl_secs}s`);
      }
    } catch {
      /* ignore */
    }
  });

  rotateBtn?.addEventListener("click", async () => {
    rotateBtn.disabled = true;
    try {
      const res = await fetch(`/api/auth/rotate-key?principal=${encodeURIComponent(principal)}`, {
        method: "POST",
      });
      const data = await res.json();
      if (res.ok && data.ok) {
        renderKeys(data.keys || [], data.new_kid);
        if (rotateBanner) {
          rotateBanner.removeAttribute("hidden");
          rotateBanner.innerHTML = `<span class="pill pill-success mono">ROTATED</span> <strong>${escapeHtml(data.previous_kid)}</strong> → <strong>${escapeHtml(data.new_kid)}</strong> · Pre-rotation JWT still valid: <strong>${data.pre_rotation_token_still_valid ? "YES" : "NO"}</strong> · New JWT valid: <strong>${data.post_rotation_token_valid ? "YES" : "NO"}</strong>`;
        }
        showToast(`Rotated Ed25519 key to ${data.new_kid} (zero-downtime)`);
      }
    } finally {
      rotateBtn.disabled = false;
    }
  });

  replayProjBtn?.addEventListener("click", async () => {
    replayProjBtn.disabled = true;
    const activeTenant = document.documentElement.dataset.tenantId || "production";
    try {
      const res = await fetch(
        `/api/workflows/replay-projections?principal=${encodeURIComponent(principal)}&tenant=${encodeURIComponent(activeTenant)}`,
        { method: "POST" },
      );
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        const t = data.totals || {};
        const n = data.newly_projected || {};
        const added = Number(n.sla_certifications || 0) + Number(n.catalog_governance_changes || 0);
        if (replayProjBanner) {
          replayProjBanner.removeAttribute("hidden");
          replayProjBanner.innerHTML = `<span class="pill pill-success mono">REPLAYED</span> tenant=<code>${escapeHtml(data.tenant_id || activeTenant)}</code> · SLA Certs: <strong>${Number(t.sla_certifications || 0)}</strong> · SLA Changes: <strong>${Number(t.sla_change_history || 0)}</strong> · Classifications: <strong>${Number(t.classification_change_history || 0)}</strong> · Schemas: <strong>${Number(t.schema_change_history || 0)}</strong> · Newly projected: <strong>${added}</strong>`;
        }
        showToast(`Replayed ADT projections (${added} newly projected)`);
      } else {
        const msg = data.error || data.error_reason || `HTTP ${res.status}`;
        if (replayProjBanner) {
          replayProjBanner.removeAttribute("hidden");
          replayProjBanner.innerHTML = `<span class="pill pill-danger mono">ERROR</span> ${escapeHtml(msg)}`;
        }
      }
    } finally {
      replayProjBtn.disabled = false;
    }
  });

  sessionLoginBtn?.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ principal }),
      });
      const data = await res.json();
      if (res.ok && data.ok) {
        const probeRes = await fetch("/api/kernel/trust-probe", { method: "POST" });
        const probe = await probeRes.json().catch(() => ({}));
        if (sessionBanner) {
          sessionBanner.hidden = false;
          sessionBanner.innerHTML = `<span class="pill pill-success mono">HTTPONLY SESSION ACTIVE</span> cookie=<code>${escapeHtml(data.cookie_name)}</code> · alg=<strong>${escapeHtml(data.alg)}</strong> · verified trust-probe auth_source=<strong>${escapeHtml(probe.auth_source || "cookie-session")}</strong>`;
        }
        showToast(`Signed in via HttpOnly ${data.alg} session cookie`);
      }
    } catch {
      /* ignore */
    }
  });

  sessionLogoutBtn?.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/auth/session", { method: "DELETE" });
      if (res.ok && sessionBanner) {
        sessionBanner.hidden = false;
        sessionBanner.innerHTML = `<span class="pill mono">SESSION SIGNED OUT</span> Cleared <code>portico_session</code> HttpOnly cookie.`;
        showToast("Signed out HttpOnly session cookie");
      }
    } catch {
      /* ignore */
    }
  });

  refreshBtn?.addEventListener("click", refresh);

  const opsGrid = document.getElementById("ops-layout-grid");
  const opsTabs = Array.from(document.querySelectorAll("[data-ops-tab]"));
  const opsPanels = Array.from(document.querySelectorAll("[data-ops-panel]"));
  const applyOpsTab = (tab, syncUrl = true) => {
    const active = [
      "overview",
      "feature-flags",
      "governance",
      "workflows",
      "rum",
      "jwks",
      "resilience",
      "canary",
    ].includes(tab)
      ? tab
      : "overview";
    for (const btn of opsTabs) {
      const match = btn.getAttribute("data-ops-tab") === active;
      btn.classList.toggle("is-active", match);
      btn.setAttribute("aria-selected", String(match));
    }
    opsGrid?.classList.toggle("is-focused", active !== "overview");
    for (const panel of opsPanels) {
      const pName = panel.getAttribute("data-ops-panel");
      panel.hidden = active !== "overview" && pName !== active;
    }
    if (syncUrl) {
      syncUrlParamsDebounced({ tab: active === "overview" ? null : active }, 50);
    }
  };
  for (const btn of opsTabs) {
    btn.addEventListener("click", () =>
      applyOpsTab(btn.getAttribute("data-ops-tab") || "overview", true),
    );
  }
  const initialTab = new URLSearchParams(window.location.search).get("tab");
  if (initialTab) applyOpsTab(initialTab, false);

  // --- Feature Flags & Visibility Controls ---
  const ffCard = document.getElementById("ops-feature-flags-card");
  const ffTbody = document.getElementById("ops-ff-tbody");
  const ffSummaryPill = document.getElementById("ops-ff-summary-pill");
  const ffBanner = document.getElementById("ops-ff-status-banner");
  const ffSearchInput = document.getElementById("ops-ff-search");
  const ffScopeFilter = document.getElementById("ops-ff-scope-filter");
  const ffRefreshBtn = document.getElementById("ops-ff-refresh-btn");
  const ffOverrideDisclosure = document.getElementById("ops-ff-override-disclosure");
  const ffOverrideForm = document.getElementById("ops-ff-override-form");
  const ffOvKey = document.getElementById("ops-ff-ov-key");
  const ffOvLayer = document.getElementById("ops-ff-ov-layer");
  const ffOvTarget = document.getElementById("ops-ff-ov-target");
  const ffOvState = document.getElementById("ops-ff-ov-state");
  const ffOvClearBtn = document.getElementById("ops-ff-ov-clear-btn");
  const ffEvalForm = document.getElementById("ops-ff-eval-form");
  const ffEvalKey = document.getElementById("ops-ff-eval-key");
  const ffEvalPrincipal = document.getElementById("ops-ff-eval-principal");
  const ffEvalTenant = document.getElementById("ops-ff-eval-tenant");
  const ffEvalRoles = document.getElementById("ops-ff-eval-roles");
  const ffEvalResult = document.getElementById("ops-ff-eval-result");
  const ffCreateForm = document.getElementById("ops-ff-create-form");
  const ffNewKey = document.getElementById("ops-ff-new-key");
  const ffNewLabel = document.getElementById("ops-ff-new-label");
  const ffNewScope = document.getElementById("ops-ff-new-scope");
  const ffNewState = document.getElementById("ops-ff-new-state");
  const ffNewDesc = document.getElementById("ops-ff-new-desc");

  let flagDefs = [];

  const showFfBanner = (html, isError = false) => {
    if (!ffBanner) return;
    ffBanner.hidden = false;
    ffBanner.style.borderInlineStart = isError
      ? "4px solid var(--danger-500, #dc2626)"
      : "4px solid var(--success-500, #16a34a)";
    ffBanner.innerHTML = html;
  };

  const ffScopeLabel = (scope) => {
    if (scope === "slice_route") return { text: "Feature Route", cls: "pill pill-primary mono" };
    if (scope === "ui_surface") return { text: "UI Surface", cls: "pill pill-accent mono" };
    return { text: "API / MCP", cls: "pill pill-warning mono" };
  };

  const populateFfSelects = () => {
    const prevOv = ffOvKey?.value || "";
    const prevEval = ffEvalKey?.value || "";
    const optsHtml = flagDefs
      .map(
        (d) =>
          `<option value="${escapeHtml(d.key)}">${escapeHtml(d.key)} — ${escapeHtml(d.label || d.key)}</option>`,
      )
      .join("");
    if (ffOvKey) {
      ffOvKey.innerHTML = optsHtml;
      if (prevOv && flagDefs.some((d) => d.key === prevOv)) ffOvKey.value = prevOv;
    }
    if (ffEvalKey) {
      ffEvalKey.innerHTML = optsHtml;
      if (prevEval && flagDefs.some((d) => d.key === prevEval)) ffEvalKey.value = prevEval;
    }
  };

  const renderFfRows = () => {
    if (!ffTbody) return;
    const q = (ffSearchInput?.value || "").trim().toLowerCase();
    const scopeVal = ffScopeFilter?.value || "all";
    const filtered = flagDefs.filter((d) => {
      if (scopeVal !== "all" && d.scope !== scopeVal) return false;
      if (q) {
        const hay = `${d.key} ${d.label || ""} ${d.description || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      ffTbody.innerHTML = `<tr><td colspan="6" class="text-muted">No feature flags match the current filter.</td></tr>`;
      return;
    }

    const statePresets = ["on", "off", "rollout:10%", "rollout:25%", "rollout:50%", "rollout:75%"];
    ffTbody.innerHTML = filtered
      .map((d) => {
        const sc = ffScopeLabel(d.scope);
        const rawState = String(d.default_state || "off").trim().toLowerCase();
        const curState =
          rawState === "enabled" ? "on" : rawState === "disabled" ? "off" : rawState;
        const options = statePresets.includes(curState)
          ? statePresets
          : [curState, ...statePresets];
        const selectOpts = options
          .map(
            (st) =>
              `<option value="${escapeHtml(st)}"${st === curState ? " selected" : ""}>${escapeHtml(st)}</option>`,
          )
          .join("");
        const ksActive = Boolean(d.kill_switch);
        const ksBtnCls = ksActive ? "btn btn-sm btn-danger" : "btn btn-sm";
        const ksLabel = ksActive ? "KILLED" : "Armed";

        const ovBadges = [];
        for (const [k, v] of Object.entries(d.tenant_overrides || {})) {
          ovBadges.push(
            `<span class="portico-ff-override-badge mono">tenant:${escapeHtml(k)}=${escapeHtml(v)}</span>`,
          );
        }
        for (const [k, v] of Object.entries(d.role_overrides || {})) {
          ovBadges.push(
            `<span class="portico-ff-override-badge mono">role:${escapeHtml(k)}=${escapeHtml(v)}</span>`,
          );
        }
        for (const [k, v] of Object.entries(d.principal_overrides || {})) {
          ovBadges.push(
            `<span class="portico-ff-override-badge mono">user:${escapeHtml(k)}=${v ? "on" : "off"}</span>`,
          );
        }
        if (d.env_override) {
          ovBadges.push(
            `<span class="portico-ff-override-badge mono">env=${escapeHtml(d.env_override)}</span>`,
          );
        }
        const ovSummary =
          ovBadges.length > 0
            ? `<div class="w-inline" style="gap:4px;flex-wrap:wrap;">${ovBadges.join("")}</div>`
            : `<span class="text-muted" style="font-size:11px;">None</span>`;

        const evalOn = Boolean(d.evaluated?.enabled);
        const evalCls = evalOn ? "pill pill-success mono" : "pill pill-danger mono";
        const evalReason = d.evaluated?.reason || "";

        return `<tr data-ff-row="${escapeHtml(d.key)}">
          <th scope="row">
            <div class="mono" style="font-size:12px;"><strong>${escapeHtml(d.key)}</strong></div>
            <div class="text-muted" style="font-size:11px;font-weight:400;">${escapeHtml(d.label || "")}</div>
          </th>
          <td><span class="${sc.cls}" style="font-size:10px;">${sc.text}</span></td>
          <td>
            <select class="portico-wf-control mono" style="max-width:130px;padding:3px 6px;font-size:11.5px;" data-ff-state-select="${escapeHtml(d.key)}" aria-label="Default state for ${escapeHtml(d.key)}">${selectOpts}</select>
          </td>
          <td>
            <button type="button" class="${ksBtnCls}" data-ff-kill-toggle="${escapeHtml(d.key)}" data-ff-killed="${ksActive ? "true" : "false"}" aria-pressed="${ksActive ? "true" : "false"}">${ksLabel}</button>
          </td>
          <td>
            <div class="w-stack" style="gap:4px;">
              ${ovSummary}
              <div><button type="button" class="btn btn-sm" style="padding:1px 7px;font-size:11px;" data-ff-edit-overrides="${escapeHtml(d.key)}">Target…</button></div>
            </div>
          </td>
          <td>
            <span class="${evalCls}" style="font-size:10.5px;">${evalOn ? "ON" : "OFF"}</span>
            <div class="text-muted mono" style="font-size:10px;margin-top:2px;">${escapeHtml(evalReason)}</div>
          </td>
        </tr>`;
      })
      .join("");
  };

  const loadFeatureFlags = async () => {
    if (!ffCard) return;
    try {
      const qs = buildApiQuery(config);
      const res = await fetch(`/api/feature-flags${qs}`, {
        cache: "no-store",
        headers: buildApiHeaders(config),
      });
      if (!res.ok) return;
      const data = await res.json();
      if (data.flags && typeof data.flags === "object") {
        window.__porticoFeatureFlags = { ...data.flags };
        applyDeclarativeFeatureFlags(window.__porticoFeatureFlags, document);
      }
      flagDefs = Array.isArray(data.definitions) ? data.definitions : [];
      const enabledCnt = flagDefs.filter((d) => d.evaluated?.enabled).length;
      const killedCnt = flagDefs.filter((d) => d.kill_switch).length;
      if (ffSummaryPill) {
        ffSummaryPill.textContent = `${flagDefs.length} flags · ${enabledCnt} ON${killedCnt > 0 ? ` · ${killedCnt} killed` : ""}`;
      }
      populateFfSelects();
      renderFfRows();
    } catch {
      /* ignore */
    }
  };

  const mutateFeatureFlag = async (key, payload, successLabel) => {
    try {
      const qs = buildApiQuery(config);
      const res = await fetch(`/api/ops/feature-flags/${encodeURIComponent(key)}${qs}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...buildApiHeaders(config),
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showFfBanner(
          `<span class="pill pill-danger mono">${escapeHtml(data.error_code || `HTTP ${res.status}`)}</span> ${escapeHtml(data.error || "Feature flag update rejected.")}`,
          true,
        );
        await loadFeatureFlags();
        return;
      }
      showFfBanner(
        `<span class="pill pill-success mono">SAVED · AUDIT #${escapeHtml(String(data.audit_sequence ?? "?"))}</span> <code>${escapeHtml(key)}</code> — ${escapeHtml(successLabel)}`,
      );
      showToast(`Updated feature flag ${key}`);
      await loadFeatureFlags();
      if (key === "ui.demo_guide" || key.startsWith("ui.nav.")) {
        setTimeout(() => window.location.reload(), 350);
      }
    } catch (err) {
      showFfBanner(
        `<span class="pill pill-danger mono">ERROR</span> ${escapeHtml(String(err))}`,
        true,
      );
    }
  };

  ffSearchInput?.addEventListener("input", renderFfRows);
  ffScopeFilter?.addEventListener("change", renderFfRows);
  ffRefreshBtn?.addEventListener("click", loadFeatureFlags);

  ffTbody?.addEventListener("change", (ev) => {
    const sel = ev.target.closest?.("select[data-ff-state-select]");
    if (!sel) return;
    const key = sel.getAttribute("data-ff-state-select");
    const nextState = sel.value;
    if (key && nextState) {
      mutateFeatureFlag(key, { default_state: nextState }, `default_state=${nextState}`);
    }
  });

  ffTbody?.addEventListener("click", (ev) => {
    const ksBtn = ev.target.closest?.("button[data-ff-kill-toggle]");
    if (ksBtn) {
      const key = ksBtn.getAttribute("data-ff-kill-toggle");
      const currentlyKilled = ksBtn.getAttribute("data-ff-killed") === "true";
      if (key) {
        mutateFeatureFlag(
          key,
          { kill_switch: !currentlyKilled },
          currentlyKilled ? "kill switch disarmed" : "EMERGENCY KILL SWITCH ENGAGED",
        );
      }
      return;
    }
    const editBtn = ev.target.closest?.("button[data-ff-edit-overrides]");
    if (editBtn) {
      const key = editBtn.getAttribute("data-ff-edit-overrides");
      if (key && ffOvKey) ffOvKey.value = key;
      if (ffOverrideDisclosure) ffOverrideDisclosure.open = true;
      ffOvTarget?.focus();
    }
  });

  ffOverrideForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const key = ffOvKey?.value || "";
    const layer = ffOvLayer?.value || "tenant";
    const target = (ffOvTarget?.value || "").trim();
    const rawState = (ffOvState?.value || "").trim();
    if (!key || !target || !rawState) return;
    const existing = flagDefs.find((d) => d.key === key);
    if (!existing) return;
    const payload = {};
    if (layer === "tenant") {
      payload.tenant_overrides = { ...(existing.tenant_overrides || {}), [target]: rawState };
    } else if (layer === "role") {
      payload.role_overrides = { ...(existing.role_overrides || {}), [target]: rawState };
    } else {
      const enabled = !/^(off|false|0|disabled)$/i.test(rawState);
      payload.principal_overrides = { ...(existing.principal_overrides || {}), [target]: enabled };
    }
    await mutateFeatureFlag(key, payload, `${layer}:${target}=${rawState}`);
  });

  ffOvClearBtn?.addEventListener("click", async () => {
    const key = ffOvKey?.value || "";
    if (!key) return;
    try {
      const qs = buildApiQuery(config);
      const res = await fetch(
        `/api/ops/feature-flags/${encodeURIComponent(key)}/overrides${qs}`,
        { method: "DELETE", headers: buildApiHeaders(config) },
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showFfBanner(
          `<span class="pill pill-danger mono">${escapeHtml(data.error_code || `HTTP ${res.status}`)}</span> ${escapeHtml(data.error || "Failed to clear overrides.")}`,
          true,
        );
        return;
      }
      showFfBanner(
        `<span class="pill pill-success mono">CLEARED · AUDIT #${escapeHtml(String(data.audit_sequence ?? "?"))}</span> Cleared all targeting overrides on <code>${escapeHtml(key)}</code>.`,
      );
      await loadFeatureFlags();
    } catch (err) {
      showFfBanner(
        `<span class="pill pill-danger mono">ERROR</span> ${escapeHtml(String(err))}`,
        true,
      );
    }
  });

  ffEvalForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const key = ffEvalKey?.value || "";
    if (!key || !ffEvalResult) return;
    const extra = { key };
    const tp = (ffEvalPrincipal?.value || "").trim();
    const tt = (ffEvalTenant?.value || "").trim();
    const tr = (ffEvalRoles?.value || "").trim();
    if (tp) extra.target_principal = tp;
    if (tt) extra.target_tenant = tt;
    if (tr) extra.target_roles = tr;
    const qs = buildApiQuery(config, extra);
    ffEvalResult.textContent = "Evaluating…";
    try {
      const res = await fetch(`/api/ops/feature-flags/evaluate${qs}`, {
        cache: "no-store",
        headers: buildApiHeaders(config),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        ffEvalResult.innerHTML = `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR")}</span> ${escapeHtml(data.error || "Evaluation failed")}`;
        return;
      }
      const cls = data.enabled ? "pill pill-success mono" : "pill pill-danger mono";
      ffEvalResult.innerHTML = `<span class="${cls}">${data.enabled ? "ENABLED" : "DISABLED"}</span> <span>reason=<code>${escapeHtml(data.reason || "")}</code> · bucket=<code>${escapeHtml(String(data.bucket ?? ""))}</code> · tenant=<code>${escapeHtml(data.target_tenant || "")}</code></span>`;
    } catch (err) {
      ffEvalResult.textContent = `Error: ${String(err)}`;
    }
  });

  ffCreateForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const key = (ffNewKey?.value || "").trim();
    if (!key) return;
    const payload = {
      key,
      label: (ffNewLabel?.value || "").trim() || key,
      scope: ffNewScope?.value || "ui_surface",
      default_state: ffNewState?.value || "off",
      description: (ffNewDesc?.value || "").trim(),
    };
    try {
      const qs = buildApiQuery(config);
      const res = await fetch(`/api/ops/feature-flags${qs}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...buildApiHeaders(config),
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showFfBanner(
          `<span class="pill pill-danger mono">${escapeHtml(data.error_code || `HTTP ${res.status}`)}</span> ${escapeHtml(data.error || "Create failed.")}`,
          true,
        );
        return;
      }
      showFfBanner(
        `<span class="pill pill-success mono">CREATED · AUDIT #${escapeHtml(String(data.audit_sequence ?? "?"))}</span> Registered feature flag <code>${escapeHtml(key)}</code>.`,
      );
      ffCreateForm.reset();
      await loadFeatureFlags();
    } catch (err) {
      showFfBanner(
        `<span class="pill pill-danger mono">ERROR</span> ${escapeHtml(String(err))}`,
        true,
      );
    }
  });

  const ffCardEl = document.getElementById("ops-feature-flags-card");
  ffCardEl?.addEventListener("portico.event.v1.ops_feature_flag_created", async (ev) => {
    let data = ev.detail;
    if (typeof data === "string") {
      try {
        data = JSON.parse(data);
      } catch (_) {
        data = null;
      }
    }
    if (!data?.ok) return;
    const key = String(data.flag?.key || "");
    showFfBanner(
      `<span class="pill pill-success mono">CREATED · AUDIT #${escapeHtml(String(data.audit_sequence ?? "?"))}</span> Registered feature flag <code>${escapeHtml(key)}</code>.`,
    );
    await loadFeatureFlags();
  });

  loadFeatureFlags();
  window.addEventListener("portico.event.v1.feature_flags_updated", loadFeatureFlags);

  const waitingListEl = document.getElementById("ops-waiting-list");
  const waitingCountEl = document.getElementById("ops-waiting-count");
  const refreshWaitingRail = async () => {
    if (!waitingListEl) return;
    try {
      const res = await fetch(`/api/notifications?principal=${encodeURIComponent(principal)}`, {
        cache: "no-store",
      });
      if (!res.ok) return;
      const d = await res.json();
      const items = Array.isArray(d.notifications) ? d.notifications : [];
      if (waitingCountEl) waitingCountEl.textContent = String(items.length);
      if (window.porticoHypermedia?.morphUrl) {
        window.porticoHypermedia.morphUrl(
          `/api/ops/fragments/waiting?principal=${encodeURIComponent(principal)}`,
          "#ops-waiting-list",
        );
      }
    } catch {
      /* ignore */
    }
  };
  const renderConnectorsCard = async () => {
    let host = document.getElementById("ops-external-connectors-card");
    if (!host) {
      host = document.createElement("section");
      host.id = "ops-external-connectors-card";
      host.className = "portico-card w-stack";
      host.style.cssText = "padding:14px 16px;margin-top:14px;gap:10px;";
      root.appendChild(host);
    }
    try {
      const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
      const res = await fetch(`/api/ops/connectors${qs}`, { cache: "no-store" });
      if (!res.ok) {
        host.hidden = true;
        return;
      }
      const data = await res.json().catch(() => ({}));
      const connectors = Array.isArray(data.connectors) ? data.connectors : [];
      const deliveries = Array.isArray(data.deliveries) ? data.deliveries : [];
      host.hidden = false;

      const hmacPill = data.hmac_webhook_enforced
        ? `<span class="pill pill-healthy mono">HMAC-SHA256 Enforced</span>`
        : `<span class="pill pill-warn mono">HMAC-SHA256 Optional (Dev)</span>`;

      const connCards = connectors
        .map((c) => {
          const pillCls = c.configured ? "pill-healthy" : "pill-warn";
          return `<div class="w-card" style="padding:10px 12px;display:flex;flex-direction:column;gap:6px;">
            <div class="w-row" style="gap:6px;align-items:center;flex-wrap:wrap;">
              <strong style="font-size:13px;">${escapeHtml(c.display_name)}</strong>
              <span class="pill ${pillCls} mono" style="font-size:10px;">${escapeHtml(c.mode_badge)}</span>
            </div>
            <div class="text-muted mono" style="font-size:11px;">${escapeHtml(c.protocol)}</div>
            <div class="text-muted" style="font-size:11px;">Env: <span class="mono">${escapeHtml(c.env_var)}</span></div>
            <div class="w-inline" style="gap:6px;margin-top:2px;">
              <button type="button" class="btn btn-sm btn-primary" data-ops-test-connector="${escapeHtml(c.kind)}">Send Test</button>
            </div>
          </div>`;
        })
        .join("");

      const dlvRows =
        deliveries.length === 0
          ? `<div class="text-muted" style="font-size:12px;">No outbound connector deliveries recorded yet. Click <strong>Send Test</strong> to inspect vendor payload envelopes.</div>`
          : deliveries
              .slice(0, 8)
              .map(
                (d) => `<details class="w-card" style="padding:7px 10px;">
                  <summary style="cursor:pointer;display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px;">
                    <span class="pill ${d.status === "delivered_live" ? "pill-healthy" : "pill-info"} mono" style="font-size:10px;">${escapeHtml(d.status)}</span>
                    <strong>${escapeHtml(d.connector_name)}</strong>
                    <span>${escapeHtml(d.title)}</span>
                    <span class="text-muted mono" style="margin-left:auto;font-size:11px;">${escapeHtml(d.domain_id)} · ${escapeHtml(d.sent_by)}</span>
                  </summary>
                  <pre class="mono" style="margin:8px 0 0;padding:8px;background:var(--surface-subtle,#f8fafc);border-radius:6px;font-size:11px;overflow:auto;max-height:220px;">${escapeHtml(JSON.stringify(d.payload_preview, null, 2))}</pre>
                </details>`,
              )
              .join("");

      host.innerHTML = `
        <div class="w-row" style="align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <div>
            <h3 style="margin:0;font-size:14.5px;">External Connectors &amp; Inbound Webhook Health</h3>
            <div class="text-muted" style="font-size:12px;">Pluggable live HTTP or graceful dry-run preview adapters with HMAC-SHA256 webhook verification.</div>
          </div>
          <div class="w-inline" style="gap:6px;flex-wrap:wrap;">
            ${hmacPill}
            <button type="button" class="btn btn-sm" id="btn-ops-verify-hmac">Verify HMAC-SHA256</button>
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;">${connCards}</div>
        <div id="ops-connectors-hmac-result" class="text-muted mono" style="font-size:11.5px;" hidden></div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <strong style="font-size:12px;color:var(--fg-muted);text-transform:uppercase;letter-spacing:0.04em;">Recent Outbound Deliveries (${deliveries.length})</strong>
          ${dlvRows}
        </div>
      `;

      host.querySelectorAll("[data-ops-test-connector]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const kind = btn.getAttribute("data-ops-test-connector");
          btn.disabled = true;
          btn.textContent = "Sending…";
          try {
            const r = await fetch(`/api/ops/connectors/${encodeURIComponent(kind)}/test${qs}`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({}),
            });
            const resp = await r.json().catch(() => ({}));
            if (r.ok && resp.ok !== false) {
              showToast(resp.message || "Connector test dispatched");
              await renderConnectorsCard();
            } else {
              showToast(resp.error || "Connector test failed");
              btn.disabled = false;
              btn.textContent = "Send Test";
            }
          } catch (err) {
            showToast(`Connector test failed: ${err?.message || err}`);
            btn.disabled = false;
            btn.textContent = "Send Test";
          }
        });
      });

      document.getElementById("btn-ops-verify-hmac")?.addEventListener("click", async (evBtn) => {
        const b = evBtn.currentTarget;
        b.disabled = true;
        try {
          const r = await fetch(`/api/ops/connectors/webhook-verify${qs}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ tamper: false }),
          });
          const d = await r.json().catch(() => ({}));
          const out = document.getElementById("ops-connectors-hmac-result");
          if (out) {
            out.hidden = false;
            out.textContent = d.verified
              ? `HMAC-SHA256 Verified ✓ (${d.header}: ${String(d.signature_sample || "").slice(0, 32)}…)`
              : "HMAC-SHA256 Verification Failed";
          }
          showToast(d.verified ? "Inbound webhook HMAC-SHA256 verified ✓" : "HMAC verification failed");
        } finally {
          b.disabled = false;
        }
      });
    } catch {
      host.hidden = true;
    }
  };

  refreshWaitingRail();
  refresh();
  renderConnectorsCard();
  // Live SSE (`datastar-patch-elements` + typed portal events) drives immediate Ops updates.
  let opsSseDebounce = null;
  const scheduleOpsRefresh = () => {
    if (opsSseDebounce) clearTimeout(opsSseDebounce);
    opsSseDebounce = setTimeout(() => {
      opsSseDebounce = null;
      refresh();
      refreshWaitingRail();
    }, OPS_SSE_DEBOUNCE_MS);
  };
  for (const evtName of [
    "portico.event.v1.audit_updated",
    "portico.event.v1.policy_reloaded",
    "portico:canary-rolled-back",
    "portico.event.v1.canary_updated",
    "portico.event.v1.workflow_updated",
    "portico.event.v1.notification_pushed",
  ]) {
    window.addEventListener(evtName, scheduleOpsRefresh);
  }
  setInterval(() => {
    refresh();
    refreshWaitingRail();
  }, OPS_FALLBACK_POLL_MS);
}

/**
 * Wire Cedar Policy Playground (`#portico-policy-playground`): live simulator, draft sandbox & diff,
 * SoD two-governor proposals, hot-reload, rollback, and sub-tabs.
 */
export function wirePolicyPlayground(config = {}) {
  const root = document.getElementById("portico-policy-playground");
  if (!root) return;

  const caller = getActivePrincipal(config, root);
  const form = document.getElementById("portico-policy-sim-form");
  const principalEl = document.getElementById("sim-principal");
  const actionEl = document.getElementById("sim-action");
  const resourceEl = document.getElementById("sim-resource");
  const columnsEl = document.getElementById("sim-columns");
  const revokedEl = document.getElementById("sim-revoked");
  const resultEl = document.getElementById("policy-sim-result");

  const PRESETS = config.policyPresets || {};

  const runSimulation = async () => {
    const columns = (columnsEl?.value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const payload = {
      principal: principalEl?.value || config.defaultPrincipal || caller,
      action: actionEl?.value || "",
      resource: resourceEl?.value || "",
      columns,
      simulate_obo_revoked: Boolean(revokedEl?.checked),
    };
    if (resultEl) resultEl.innerHTML = `<div class="text-muted">Evaluating Cedar policies…</div>`;
    try {
      const res = await fetch(`/api/policies/simulate?principal=${encodeURIComponent(caller)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        if (resultEl) {
          resultEl.innerHTML = `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR")}</span> ${escapeHtml(data.error_reason || "Evaluation failed")}`;
        }
        return;
      }

      const decCls =
        data.decision === "allow"
          ? "pill pill-success mono"
          : data.decision === "revoked"
            ? "pill pill-danger mono"
            : "pill pill-warning mono";
      const matched = Array.isArray(data.matched_policies) ? data.matched_policies : [];
      const rls = Array.isArray(data.rls_predicates) ? data.rls_predicates : [];
      const allowedCols = Array.isArray(data.cls_allowed) ? data.cls_allowed : [];
      const droppedCols = Array.isArray(data.cls_dropped) ? data.cls_dropped : [];

      root.querySelectorAll("[data-policy-pill]").forEach((el) => {
        const pid = el.getAttribute("data-policy-pill");
        const isHit = matched.includes(pid);
        el.classList.toggle("pill-success", isHit);
      });

      if (resultEl) {
        resultEl.innerHTML = `
          <div class="w-inline" style="flex-wrap:wrap;gap:8px;" data-sim-decision="${escapeHtml(data.decision)}">
            <span class="${decCls}">${escapeHtml(String(data.decision).toUpperCase())}</span>
            <span class="mono"><strong>${escapeHtml(data.principal)}</strong> (${escapeHtml(data.display_name)})</span>
            <span class="pill mono">${escapeHtml(data.action)}</span>
            <span class="pill mono">${escapeHtml(data.resource)}</span>
            ${data.obo_delegation ? `<span class="pill pill-accent mono">OBO ${escapeHtml(data.obo_delegation)}</span>` : ""}
          </div>
          <div class="text-muted" style="font-size:12px;">${escapeHtml(data.reason)}</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;font-size:12px;">
            <div><strong>Matched Cedar Rules:</strong> <span class="mono" data-sim-matched="true">${matched.length ? escapeHtml(matched.join(", ")) : "none"}</span></div>
            <div><strong>RLS Predicates:</strong> <span class="mono" data-sim-rls="true">${rls.length ? escapeHtml(rls.join(" && ")) : "unrestricted"}</span></div>
            <div><strong>CLS Allowed:</strong> <span class="mono">${allowedCols.length ? escapeHtml(allowedCols.join(", ")) : "—"}</span></div>
            <div><strong>CLS Dropped:</strong> <span class="mono" style="color:${droppedCols.length ? "#b45309" : "inherit"};" data-sim-cls-dropped="true">${droppedCols.length ? escapeHtml(droppedCols.join(", ")) : "none"}</span></div>
          </div>
        `;
      }
    } catch {
      if (resultEl) {
        resultEl.innerHTML = `<div class="text-muted">Network error running simulation.</div>`;
      }
    }
  };

  form?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    runSimulation();
  });

  root.querySelectorAll("[data-sim-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const presetId = btn.getAttribute("data-sim-preset");
      const p = PRESETS[presetId] || (btn.dataset.simPrincipal ? {
        principal: btn.dataset.simPrincipal,
        action: btn.dataset.simAction || "",
        resource: btn.dataset.simResource || "",
        columns: btn.dataset.simColumns || "",
        revoked: btn.dataset.simRevoked === "true",
      } : null);
      if (!p) return;
      if (principalEl && p.principal) principalEl.value = p.principal;
      if (actionEl && p.action) actionEl.value = p.action;
      if (resourceEl && p.resource) resourceEl.value = p.resource;
      if (columnsEl && typeof p.columns === "string") columnsEl.value = p.columns;
      if (revokedEl) revokedEl.checked = Boolean(p.revoked);
      runSimulation();
    });
  });

  runSimulation();

  const sliceSel = document.getElementById("draft-slice-select");
  const editor = document.getElementById("draft-cedar-editor");
  const draftResult = document.getElementById("draft-diff-result");
  const btnSimDraft = document.getElementById("btn-simulate-draft");
  const btnDemoExpose = document.getElementById("btn-draft-demo-expose");
  const btnDemoViolation = document.getElementById("btn-draft-demo-violation");

  const loadSliceIntoEditor = (sid) => {
    if (!sid) return;
    const pre = root.querySelector(`pre[data-slice-cedar="${CSS.escape(sid)}"]`);
    if (pre && editor) {
      editor.value = pre.textContent || "";
    }
  };
  sliceSel?.addEventListener("change", () => loadSliceIntoEditor(sliceSel.value));

  const resolveDraftSliceId = () =>
    sliceSel?.value || config.draftSliceId || sliceSel?.options?.[0]?.value || "";

  const runDraftSimulation = async () => {
    const columns = (columnsEl?.value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const payload = {
      slice_id: resolveDraftSliceId(),
      draft_cedar: editor?.value || "",
      principal: principalEl?.value || config.defaultPrincipal || caller,
      action: actionEl?.value || "",
      resource: resourceEl?.value || "",
      columns,
      simulate_obo_revoked: Boolean(revokedEl?.checked),
    };
    if (draftResult) {
      draftResult.innerHTML = `<div class="text-muted">Validating draft Cedar &amp; computing impact diff…</div>`;
    }
    try {
      const res = await fetch(
        `/api/policies/simulate-draft?principal=${encodeURIComponent(caller)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      const data = await res.json();
      if (!res.ok || !data.ok) {
        if (draftResult) {
          draftResult.innerHTML = `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR")}</span> ${escapeHtml(data.error_reason || "Draft simulation failed")}`;
        }
        return;
      }
      if (draftResult && typeof data.result_html === "string" && window.porticoHypermedia?.applyFragmentSwap) {
        window.porticoHypermedia.applyFragmentSwap(draftResult, data.result_html, "morph");
        return;
      }
      if (!data.valid) {
        if (draftResult) {
          draftResult.textContent = data.validation_error || "Invalid Cedar draft";
        }
        return;
      }
    } catch {
      if (draftResult) {
        draftResult.textContent = "Network error running draft simulation.";
      }
    }
  };

  btnSimDraft?.addEventListener("click", runDraftSimulation);

  btnDemoExpose?.addEventListener("click", () => {
    const targetSlice = config.draftExposePreset?.slice_id || config.draftSliceId || resolveDraftSliceId();
    if (sliceSel && targetSlice) sliceSel.value = targetSlice;
    loadSliceIntoEditor(targetSlice);
    if (config.draftExposePreset) {
      if (principalEl && config.draftExposePreset.principal) {
        principalEl.value = config.draftExposePreset.principal;
      }
      if (actionEl && config.draftExposePreset.action) {
        actionEl.value = config.draftExposePreset.action;
      }
      if (resourceEl && config.draftExposePreset.resource) {
        resourceEl.value = config.draftExposePreset.resource;
      }
    }
    if (revokedEl) revokedEl.checked = false;
    if (editor) {
      const rulePattern = config.draftRemoveRuleRegex
        ? new RegExp(config.draftRemoveRuleRegex, "m")
        : /@id\("[^"]*"\)\s*forbid\([\s\S]*?;\s*/m;
      editor.value = editor.value.replace(
        rulePattern,
        "// [DRAFT] Removed restrict rule to evaluate impact diff\n",
      );
    }
    runDraftSimulation();
  });

  btnDemoViolation?.addEventListener("click", () => {
    const targetSlice = config.draftSliceId || resolveDraftSliceId();
    if (sliceSel && targetSlice) sliceSel.value = targetSlice;
    const crossNs = config.draftViolationNamespace || "other_slice";
    if (editor) {
      editor.value = `@id("illegal-cross-slice-grant")\npermit(\n    principal in Role::"data_consumer",\n    action in [Action::"ViewAudit"],\n    resource is Row\n) when {\n    resource.namespace == "${crossNs}"\n};\n`;
    }
    runDraftSimulation();
  });

  const btnPropose = document.getElementById("btn-propose-draft");
  const btnRefreshProps = document.getElementById("btn-refresh-proposals");
  const proposalsBody = document.getElementById("policy-proposals-body");
  const liveGenPill = document.getElementById("policy-live-gen");
  const propBanner = document.getElementById("proposal-status-banner");

  const showPropBanner = (kind, html) => {
    if (!propBanner) return;
    propBanner.hidden = false;
    propBanner.style.background =
      kind === "error"
        ? "rgba(220,38,38,0.08)"
        : kind === "success"
          ? "rgba(22,163,74,0.08)"
          : "rgba(3,105,161,0.08)";
    propBanner.style.border =
      kind === "error"
        ? "1px solid rgba(220,38,38,0.3)"
        : kind === "success"
          ? "1px solid rgba(22,163,74,0.3)"
          : "1px solid rgba(3,105,161,0.3)";
    propBanner.innerHTML = html;
  };

  const buildLineDiffHtml = (beforeText, afterText) => {
    const a = String(beforeText || "").replace(/\r\n/g, "\n").split("\n");
    const b = String(afterText || "").replace(/\r\n/g, "\n").split("\n");
    const aSet = new Set(a);
    const bSet = new Set(b);
    const lines = [];
    let added = 0;
    let removed = 0;
    for (const line of a) {
      if (!bSet.has(line) && line.trim().length > 0) {
        removed += 1;
        lines.push(
          `<div style="color:#fca5a5;background:rgba(220,38,38,0.18);padding:1px 6px;">- ${escapeHtml(line)}</div>`,
        );
      }
    }
    for (const line of b) {
      if (!aSet.has(line) && line.trim().length > 0) {
        added += 1;
        lines.push(
          `<div style="color:#86efac;background:rgba(22,163,74,0.18);padding:1px 6px;">+ ${escapeHtml(line)}</div>`,
        );
      }
    }
    if (lines.length === 0) {
      return `<div class="text-muted" style="font-size:11px;">No line-level changes relative to baseline policy.</div>`;
    }
    return `<div class="mono" style="font-size:11px;margin-bottom:4px;"><span style="color:#16a34a;">+${added}</span> / <span style="color:#dc2626;">-${removed}</span> line(s)</div><div class="mono" style="font-size:11px;background:#0f172a;color:#e2e8f0;border-radius:6px;padding:6px 0;overflow-x:auto;">${lines.join("")}</div>`;
  };

  const resolveSecondGovernor = (proposer) => {
    const pair =
      Array.isArray(config.policyApproverPair) && config.policyApproverPair.length >= 2
        ? config.policyApproverPair
        : (root.dataset.approvers || "")
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
    if (pair.length >= 2) {
      return pair.find((gov) => gov !== proposer) || pair[0];
    }
    return proposer === "governor-2" ? "governor-1" : "governor-2";
  };

  let latestProposals = [];
  const renderProposals = (data) => {
    if (liveGenPill && data.live_generation) {
      liveGenPill.textContent = `live gen: v${data.live_generation}`;
    }
    const kpiGen = document.getElementById("policies-kpi-gen");
    if (kpiGen && data.live_generation) kpiGen.textContent = `v${data.live_generation}`;
    const list = Array.isArray(data.proposals) ? data.proposals : [];
    const kpiPending = document.getElementById("policies-kpi-pending");
    if (kpiPending) {
      kpiPending.textContent = String(list.filter((p) => p.status === "pending").length);
    }
    latestProposals = list;
    if (proposalsBody && window.porticoHypermedia?.morphUrl) {
      window.porticoHypermedia.morphUrl(
        `/api/policies/fragments/proposals?principal=${encodeURIComponent(caller)}`,
        "#policy-proposals-body",
      );
    }
  };

  const refreshProposals = async () => {
    try {
      const res = await fetch(`/api/policies/proposals?principal=${encodeURIComponent(caller)}`, {
        cache: "no-store",
      });
      if (!res.ok) return;
      renderProposals(await res.json());
    } catch {
      /* ignore */
    }
  };

  btnPropose?.addEventListener("click", async () => {
    const sliceId = resolveDraftSliceId();
    const draftCedar = editor?.value || "";
    try {
      const res = await fetch(`/api/policies/proposals?principal=${encodeURIComponent(caller)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          slice_id: sliceId,
          draft_cedar: draftCedar,
          summary: `Draft policy promotion for ${sliceId}`,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showPropBanner(
          "error",
          `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR")}</span> ${escapeHtml(data.error_reason || "Proposal rejected")}`,
        );
        return;
      }
      showPropBanner(
        "info",
        `<span class="pill pill-primary mono">PROPOSED</span> <strong>${escapeHtml(data.proposal.id)}</strong> submitted by <strong>${escapeHtml(data.proposal.proposer)}</strong> (<a href="/audit?action=Policy">audit #${escapeHtml(data.audit_sequence)}</a>). Awaiting second Governor SoD approval.`,
      );
      refreshProposals();
    } catch {
      showPropBanner("error", "Network error submitting policy proposal.");
    }
  });

  proposalsBody?.addEventListener("click", async (ev) => {
    const diffBtn = ev.target.closest?.("button[data-prop-diff]");
    if (diffBtn) {
      const propId = diffBtn.getAttribute("data-prop-diff");
      const diffRow = document.getElementById(`prop-diff-row-${propId}`);
      const prop = latestProposals.find((p) => p.id === propId);
      if (diffRow && prop) {
        if (!diffRow.hidden) {
          diffRow.hidden = true;
          return;
        }
        const livePre = document.querySelector(`pre[data-slice-cedar="${prop.slice_id}"]`);
        const baseline = prop.previous_cedar || livePre?.textContent || "";
        const td = diffRow.querySelector("td");
        if (td) {
          td.innerHTML = `<div style="margin-bottom:6px;font-size:12px;"><strong>Cedar Diff for ${escapeHtml(prop.id)}</strong> (<code>${escapeHtml(prop.slice_id)}</code> · ${escapeHtml(prop.summary || "")})</div>${buildLineDiffHtml(baseline, prop.draft_cedar)}`;
        }
        diffRow.hidden = false;
      }
      return;
    }

    const rejectBtn = ev.target.closest?.("button[data-prop-reject]");
    if (rejectBtn) {
      const propId = rejectBtn.getAttribute("data-prop-reject");
      try {
        const res = await fetch(
          `/api/policies/proposals/${encodeURIComponent(propId)}/reject?principal=${encodeURIComponent(caller)}`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ reason: "Rejected during Governor peer review" }),
          },
        );
        const data = await res.json();
        if (!res.ok || !data.ok) {
          showPropBanner(
            "error",
            `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR")}</span> ${escapeHtml(data.error_reason || "Reject failed")}`,
          );
          return;
        }
        showPropBanner(
          "error",
          `<span class="pill pill-danger mono">REJECTED</span> <strong>${escapeHtml(data.proposal.id)}</strong> rejected by <strong>${escapeHtml(caller)}</strong> · <a href="/audit?action=Policy">audit #${escapeHtml(data.audit_sequence)}</a>.`,
        );
        refreshProposals();
      } catch {
        showPropBanner("error", "Network error rejecting proposal.");
      }
      return;
    }

    const rollbackBtn = ev.target.closest?.("button[data-prop-rollback]");
    if (rollbackBtn) {
      const propId = rollbackBtn.getAttribute("data-prop-rollback");
      try {
        const res = await fetch(
          `/api/policies/proposals/${encodeURIComponent(propId)}/rollback?principal=${encodeURIComponent(caller)}`,
          { method: "POST" },
        );
        const data = await res.json();
        if (!res.ok || !data.ok) {
          showPropBanner(
            "error",
            `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR")}</span> ${escapeHtml(data.error_reason || "Rollback failed")}`,
          );
          return;
        }
        showPropBanner(
          "info",
          `<span class="pill pill-primary mono">ROLLED BACK · v${escapeHtml(data.live_generation)}</span> <strong>${escapeHtml(data.proposal.id)}</strong> reverted to prior Cedar ruleset by <strong>${escapeHtml(caller)}</strong> · <a href="/audit?action=Policy">audit #${escapeHtml(data.audit_sequence)}</a>.`,
        );
        refreshProposals();
      } catch {
        showPropBanner("error", "Network error rolling back proposal.");
      }
      return;
    }

    const btn = ev.target.closest?.("button[data-prop-approve]");
    if (!btn) return;
    const propId = btn.getAttribute("data-prop-approve");
    const approver = btn.getAttribute("data-approver") || caller;
    try {
      const headers = {};
      if (approver !== caller) {
        const tokRes = await fetch("/api/auth/token", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ principal: approver, alg: "EdDSA" }),
        });
        if (tokRes.ok) {
          const tokData = await tokRes.json();
          if (tokData.access_token) {
            headers.Authorization = `Bearer ${tokData.access_token}`;
          }
        }
      }
      const res = await fetch(
        `/api/policies/proposals/${encodeURIComponent(propId)}/approve?principal=${encodeURIComponent(approver)}`,
        { method: "POST", headers },
      );
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showPropBanner(
          "error",
          `<span class="pill pill-danger mono">${escapeHtml(data.error_code || "ERR_SOD_VIOLATION")}</span> ${escapeHtml(data.error_reason || "Approval denied")} (audit #${escapeHtml(data.audit_sequence ?? "—")})`,
        );
        return;
      }
      showPropBanner(
        "success",
        `<span class="pill pill-success mono">PROMOTED · v${escapeHtml(data.live_generation)}</span> <strong>${escapeHtml(data.proposal.id)}</strong> approved by <strong>${escapeHtml(approver)}</strong> (proposer=${escapeHtml(data.proposal.proposer)}) · audit #${escapeHtml(data.audit_sequence)}. Active policies updated!`,
      );
      refreshProposals();
    } catch {
      showPropBanner("error", "Network error approving proposal.");
    }
  });

  const syncLiveSlicePolicies = async () => {
    try {
      const res = await fetch(`/api/policies?principal=${encodeURIComponent(caller)}`, {
        cache: "no-store",
      });
      if (!res.ok) return;
      const data = await res.json();
      if (typeof data.total_policies === "number") {
        document.querySelectorAll('[data-live-policy-count="true"]').forEach((el) => {
          el.textContent = String(data.total_policies);
        });
        const pill = document.getElementById("policies-total-pill");
        if (pill) pill.textContent = `${data.total_policies} Cedar Rules`;
      }
      if (liveGenPill && data.live_generation) {
        liveGenPill.textContent = `live gen: v${data.live_generation}`;
      }
      if (Array.isArray(data.slices)) {
        data.slices.forEach((s) => {
          const pre = document.querySelector(`pre[data-slice-cedar="${s.slice_id}"]`);
          if (pre) pre.textContent = s.raw_cedar || "";
          const countEl = document.querySelector(`[data-slice-rule-count="${s.slice_id}"]`);
          if (countEl) countEl.textContent = `${s.policy_count} rules`;
          const opt = sliceSel?.querySelector?.(`option[value="${s.slice_id}"]`);
          if (opt) opt.textContent = `${s.slice_id} (${s.policy_count} rules)`;
          const idsEl = document.querySelector(`[data-slice-policy-ids="${s.slice_id}"]`);
          if (idsEl && Array.isArray(s.policy_ids)) {
            idsEl.innerHTML = s.policy_ids
              .map(
                (pid) =>
                  `<span class="pill mono" data-policy-pill="${escapeHtml(pid)}" style="font-size:11px;">@${escapeHtml(pid)}</span>`,
              )
              .join("");
          }
        });
      }
    } catch {
      /* ignore */
    }
  };

  const stagedDraftBanner = document.getElementById("portico-staged-policy-draft-banner");
  const btnDismissStagedDraft = document.getElementById("btn-dismiss-staged-draft");
  btnDismissStagedDraft?.addEventListener("click", async () => {
    const stagedSlice =
      btnDismissStagedDraft.getAttribute("data-dismiss-staged-draft") ||
      stagedDraftBanner?.getAttribute("data-staged-slice") ||
      "";
    if (!stagedSlice) return;
    btnDismissStagedDraft.disabled = true;
    try {
      const res = await fetch(
        `/api/policies/draft?slice=${encodeURIComponent(stagedSlice)}&principal=${encodeURIComponent(caller)}`,
        { method: "DELETE" },
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showToast(data.reason || "Unable to dismiss staged policy draft");
        btnDismissStagedDraft.disabled = false;
        return;
      }
      stagedDraftBanner?.setAttribute("hidden", "");
      loadSliceIntoEditor(stagedSlice);
      showToast(`Dismissed staged policy draft for '${stagedSlice}'`);
    } catch {
      showToast("Network error dismissing staged policy draft");
      btnDismissStagedDraft.disabled = false;
    }
  });

  window.addEventListener("portico.event.v1.policy_reloaded", (ev) => {
    const promotedSlice = ev?.detail?.slice_id || "";
    if (
      stagedDraftBanner &&
      promotedSlice &&
      stagedDraftBanner.getAttribute("data-staged-slice") === promotedSlice
    ) {
      stagedDraftBanner.setAttribute("hidden", "");
    }
    refreshProposals();
    syncLiveSlicePolicies();
  });
  window.addEventListener("portico.event.v1.datastar_patch_elements", (ev) => {
    if (ev?.detail?.selector === "#policy-proposals-body" && ev?.detail?.applied) {
      const pendingRows = proposalsBody?.querySelectorAll?.('button[data-prop-approve]').length;
      const kpiPending = document.getElementById("policies-kpi-pending");
      if (kpiPending && typeof pendingRows === "number") {
        kpiPending.textContent = String(pendingRows);
      }
    }
  });

  const policyTabs = Array.from(root.querySelectorAll("[data-policies-tab]"));
  const policyPanels = Array.from(root.querySelectorAll("[data-policies-panel]"));
  const applyPolicyTab = (tab, syncUrl = true) => {
    const active = ["overview", "sim", "draft", "proposals", "slices"].includes(tab)
      ? tab
      : "overview";
    for (const btn of policyTabs) {
      const match = btn.getAttribute("data-policies-tab") === active;
      btn.classList.toggle("is-active", match);
      btn.setAttribute("aria-selected", String(match));
    }
    for (const panel of policyPanels) {
      const pName = panel.getAttribute("data-policies-panel");
      panel.hidden = active !== "overview" && pName !== active;
    }
    if (syncUrl) {
      syncUrlParamsDebounced({ tab: active === "overview" ? null : active }, 50);
    }
  };
  for (const btn of policyTabs) {
    btn.addEventListener("click", () =>
      applyPolicyTab(btn.getAttribute("data-policies-tab") || "overview", true),
    );
  }
  const initialPolicyTab = new URLSearchParams(window.location.search).get("tab");
  if (initialPolicyTab) applyPolicyTab(initialPolicyTab, false);

  btnRefreshProps?.addEventListener("click", refreshProposals);
  refreshProposals();
}

/**
 * Wire AI Agents & MCP Governance Console (`#portico-agents-console`): OBO kill-switch,
 * manifest-derived MCP tool catalog, JSON-RPC 2.0 tool runner, presets, and sub-tabs.
 */
export function wireAgentsConsole(config = {}) {
  const root = document.getElementById("portico-agents-console");
  if (!root) return;

  const principal = getActivePrincipal(config, root);
  const catalogBody = document.getElementById("mcp-catalog-body");
  const catalogCount = document.getElementById("mcp-catalog-count");
  const toolSelect = document.getElementById("mcp-tool-select");
  const callerSelect = document.getElementById("mcp-principal");
  const argsInput = document.getElementById("mcp-args-input");
  const hitlCheck = document.getElementById("mcp-hitl-checkbox");
  const runnerForm = document.getElementById("portico-mcp-runner-form");
  const runnerResult = document.getElementById("mcp-runner-result");
  const oboToggleBtn = document.getElementById("btn-agent-toggle-obo");
  const oboStatusPill = document.getElementById("agent-obo-status");

  const syncOboUi = (revoked) => {
    if (oboToggleBtn) {
      oboToggleBtn.dataset.revoked = String(revoked);
      oboToggleBtn.textContent = revoked ? "Restore Delegation" : "Revoke OBO (<1ms)";
    }
    if (oboStatusPill) {
      oboStatusPill.textContent = revoked ? "REVOKED (KILL-SWITCH)" : "ACTIVE (SUBJECT ∩ AGENT)";
      oboStatusPill.className = revoked ? "pill pill-danger mono" : "pill pill-success mono";
    }
    const kpiStatus = document.getElementById("agents-kpi-status");
    if (kpiStatus) {
      kpiStatus.textContent = revoked ? "REVOKED" : "ACTIVE";
      kpiStatus.style.color = revoked ? "#b91c1c" : "#15803d";
    }
  };

  oboToggleBtn?.addEventListener("click", async () => {
    const delId = oboToggleBtn.dataset.delegation || config.defaultDelegationId || "";
    if (!delId) return;
    const isRevoked = oboToggleBtn.dataset.revoked === "true";
    const endpoint = isRevoked
      ? `/api/revocations/${encodeURIComponent(delId)}/restore`
      : `/api/revocations/${encodeURIComponent(delId)}`;
    const res = await fetch(endpoint, { method: "POST" });
    if (res.ok) {
      syncOboUi(!isRevoked);
      showToast(
        !isRevoked ? `Revoked OBO delegation ${delId}` : `Restored OBO delegation ${delId}`,
      );
    }
  });

  window.addEventListener("portico.event.v1.revocation_changed", (ev) => {
    if (ev.detail && typeof ev.detail.revoked === "boolean") {
      syncOboUi(ev.detail.revoked);
    }
  });

  const loadCatalog = async () => {
    try {
      const catalogPrincipal = config.defaultPrincipal || principal;
      const qs = catalogPrincipal ? `?principal=${encodeURIComponent(catalogPrincipal)}` : "";
      const res = await fetch(`/api/mcp/tools${qs}`, {
        cache: "no-store",
        headers: { "X-Portico-No-Bearer": "1" },
      });
      if (!res.ok) return;
      const data = await res.json();
      const tools = Array.isArray(data.tools) ? data.tools : [];
      if (toolSelect && tools.length) {
        const cur = toolSelect.value;
        toolSelect.innerHTML = tools
          .map(
            (t) =>
              `<option value="${escapeHtml(t.name)}">${escapeHtml(t.name)} (${escapeHtml(t.action)})</option>`,
          )
          .join("");
        if (tools.some((t) => t.name === cur)) toolSelect.value = cur;
      }
      // `#mcp-catalog-region` is server-rendered & morphed via pure-Roc `GovernanceViews.roc`
      // (`GET /api/agents/fragments/catalog`) — zero JS table HTML duplication.
    } catch {
      /* ignore */
    }
  };

  root.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-pick-tool]");
    if (btn && toolSelect) {
      toolSelect.value = btn.getAttribute("data-pick-tool") || toolSelect.value;
    }
  });

  const invokeTool = async () => {
    let parsedArgs = {};
    try {
      parsedArgs = JSON.parse(argsInput?.value || "{}");
    } catch {
      if (runnerResult) {
        runnerResult.innerHTML = `<span class="pill pill-danger mono">INVALID JSON</span> Arguments must be valid JSON.`;
      }
      return;
    }
    const reqPrincipal =
      callerSelect?.value || config.defaultAgentPrincipal || principal || "agent";
    const toolName = toolSelect?.value || config.devHarnessDefaults?.mcpTool || "";
    const hasApproval = Boolean(hitlCheck?.checked);
    if (runnerResult) {
      runnerResult.innerHTML = `<div class="text-muted">Invoking JSON-RPC 2.0 <code>${escapeHtml(toolName)}</code>…</div>`;
    }
    try {
      const res = await fetch("/api/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Portico-No-Bearer": "1" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: Date.now(),
          method: "tools/call",
          params: {
            principal: reqPrincipal,
            name: toolName,
            arguments: parsedArgs,
            has_human_approval: hasApproval,
          },
        }),
      });
      const traceId = res.headers.get("x-portico-trace-id") || "";
      const data = await res.json();
      const traceLink = traceId
        ? `<a class="btn btn-sm" href="/audit?principal=${encodeURIComponent(principal)}&amp;trace_id=${encodeURIComponent(traceId)}">View Trace in Audit</a>`
        : "";
      if (data.error) {
        const porticoCode = data.error.data?.portico_code || `RPC_${data.error.code}`;
        const pillCls = porticoCode.includes("REVOKED")
          ? "pill pill-danger mono"
          : "pill pill-warning mono";
        if (runnerResult) {
          runnerResult.innerHTML = `
            <div class="w-row" data-mcp-status="error" data-mcp-code="${escapeHtml(porticoCode)}">
              <div class="w-inline" style="flex-wrap:wrap;gap:6px;">
                <span class="${pillCls}">${escapeHtml(porticoCode)}</span>
                <span class="mono"><strong>${escapeHtml(toolName)}</strong> · caller=${escapeHtml(reqPrincipal)} · hitl=${hasApproval}</span>
              </div>
              ${traceLink}
            </div>
            <div class="text-muted" style="font-size:12px;">${escapeHtml(data.error.message)}</div>
            <pre class="mono" style="margin:0;padding:8px;background:#0f172a;color:#e2e8f0;border-radius:6px;font-size:11px;overflow-x:auto;">${escapeHtml(JSON.stringify(data, null, 2))}</pre>
          `;
        }
      } else if (runnerResult) {
        runnerResult.innerHTML = `
          <div class="w-row" data-mcp-status="ok">
            <div class="w-inline" style="flex-wrap:wrap;gap:6px;">
              <span class="pill pill-success mono">OK · AUDIT #${Number(data.result?.audit_sequence ?? 0)}</span>
              <span class="mono"><strong>${escapeHtml(toolName)}</strong> · caller=${escapeHtml(reqPrincipal)} · hitl=${hasApproval}</span>
            </div>
            ${traceLink}
          </div>
          <pre class="mono" style="margin:0;padding:8px;background:#0f172a;color:#e2e8f0;border-radius:6px;font-size:11px;overflow-x:auto;">${escapeHtml(JSON.stringify(data.result, null, 2))}</pre>
        `;
      }
    } catch {
      if (runnerResult) {
        runnerResult.innerHTML = `<div class="text-muted">Network error invoking MCP tool.</div>`;
      }
    }
  };

  runnerForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    invokeTool();
  });

  const MCP_PRESETS = config.mcpPresets || {};

  const setToolValue = (toolName) => {
    if (!toolSelect || !toolName) return;
    if (!Array.from(toolSelect.options).some((o) => o.value === toolName)) {
      const opt = document.createElement("option");
      opt.value = toolName;
      opt.textContent = toolName;
      toolSelect.appendChild(opt);
    }
    toolSelect.value = toolName;
  };

  root.querySelectorAll("[data-mcp-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const presetId = btn.getAttribute("data-mcp-preset");
      const p = MCP_PRESETS[presetId] || (btn.dataset.mcpTool ? {
        principal: btn.dataset.mcpPrincipal || "",
        tool: btn.dataset.mcpTool,
        args: btn.dataset.mcpArgs || "{}",
        hitl: btn.dataset.mcpHitl === "true",
      } : null);
      if (!p) return;
      if (callerSelect && p.principal) callerSelect.value = p.principal;
      setToolValue(p.tool);
      if (argsInput) argsInput.value = typeof p.args === "string" ? p.args : JSON.stringify(p.args || {});
      if (hitlCheck) hitlCheck.checked = Boolean(p.hitl);
      invokeTool();
    });
  });

  const agentTabs = Array.from(root.querySelectorAll("[data-agents-tab]"));
  const agentPanels = Array.from(root.querySelectorAll("[data-agents-panel]"));
  const applyAgentTab = (tab, syncUrl = true) => {
    const active = ["overview", "mandates", "traces", "obo", "runner", "catalog"].includes(tab)
      ? tab
      : "overview";
    for (const btn of agentTabs) {
      const match = btn.getAttribute("data-agents-tab") === active;
      btn.classList.toggle("is-active", match);
      btn.setAttribute("aria-selected", String(match));
    }
    for (const panel of agentPanels) {
      const pName = panel.getAttribute("data-agents-panel");
      panel.hidden = active !== "overview" && pName !== active;
    }
    if (syncUrl) {
      syncUrlParamsDebounced({ tab: active === "overview" ? null : active }, 50);
    }
  };
  for (const btn of agentTabs) {
    btn.addEventListener("click", () =>
      applyAgentTab(btn.getAttribute("data-agents-tab") || "overview", true),
    );
  }

  // ---- Envoy 24×7 Autonomous Mandates & W3C Trace Explorer ----
  const mandatesListEl = document.getElementById("envoy-mandates-list");
  const runsListEl = document.getElementById("envoy-runs-list");
  const traceInspectorEl = document.getElementById("envoy-trace-inspector");
  const kpiMandatesEl = document.getElementById("agents-kpi-mandates");
  const kpiRunsEl = document.getElementById("agents-kpi-runs");
  const kpiHitlEl = document.getElementById("agents-kpi-hitl");
  const providerPillEl = document.getElementById("envoy-console-provider-pill");
  const statusFilterEl = document.getElementById("envoy-runs-status-filter");
  const modeFilterEl = document.getElementById("envoy-runs-mode-filter");

  const agentQs = () => (principal ? `?principal=${encodeURIComponent(principal)}` : "");

  const updateEnvoyStats = (stats, providerMode) => {
    if (stats) {
      if (kpiMandatesEl) kpiMandatesEl.textContent = `${stats.active_mandates ?? 0}/${stats.total_mandates ?? 0}`;
      if (kpiRunsEl) kpiRunsEl.textContent = String(stats.runs_24h ?? 0);
      if (kpiHitlEl) {
        kpiHitlEl.textContent = String(stats.pending_hitl ?? 0);
        kpiHitlEl.style.color = (stats.pending_hitl ?? 0) > 0 ? "var(--color-warning,#b45309)" : "";
      }
    }
    if (providerPillEl && providerMode) {
      const live = String(providerMode).includes("anthropic");
      providerPillEl.textContent = live ? "Anthropic Live" : "Offline Fallback";
      providerPillEl.className = `pill ${live ? "pill-success" : "pill-info"} mono portico-ui-debug`;
    }
  };

  const formatMicrosUsd = (micros) => {
    const val = Number(micros || 0);
    return `$${(val / 1_000_000).toFixed(4)}`;
  };

  const statusTone = (status) => {
    const s = String(status || "").toLowerCase();
    if (s === "completed" || s === "active" || s === "allow" || s === "ok") return "pill-success";
    if (s === "awaiting_hitl" || s === "hitl_required" || s === "paused") return "pill-warning";
    if (s === "denied" || s === "deny" || s === "revoked" || s === "failed" || s === "budget_exceeded") return "pill-danger";
    return "pill-info";
  };

  const inspectTrace = async (traceOrRunId) => {
    if (!traceInspectorEl || !traceOrRunId) return;
    traceInspectorEl.innerHTML = `<div class="text-muted" style="font-size:12px;">Loading trace <code>${escapeHtml(traceOrRunId)}</code>…</div>`;
    try {
      const res = await fetch(`/api/agent/traces/${encodeURIComponent(traceOrRunId)}${agentQs()}`, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.trace) {
        traceInspectorEl.innerHTML = `<div class="pill pill-danger mono">TRACE_NOT_FOUND</div><div style="font-size:12px;">${escapeHtml(data.reason || "Unable to load trace.")}</div>`;
        return;
      }
      const { run, spans } = data.trace;
      const totalTok = (run.usage?.input_tokens || 0) + (run.usage?.output_tokens || 0) + (run.usage?.cache_read_tokens || 0);
      const hitlHtml = run.status === "awaiting_hitl" && run.hitl_pending
        ? `<div class="w-card w-stack" style="padding:10px;border:1px solid var(--color-warning,#d97706);background:#fffbeb;gap:6px;">
             <div class="w-inline"><span class="pill pill-warning mono">AWAITING HITL</span><strong>${escapeHtml(run.hitl_pending.tool_name)}</strong></div>
             <div style="font-size:12px;">${escapeHtml(run.hitl_pending.reason)}</div>
             <div class="w-inline" style="gap:6px;">
               <button type="button" class="btn btn-sm btn-primary" data-envoy-resolve-run="${escapeHtml(run.run_id)}" data-envoy-decision="approved">Approve &amp; Resume</button>
               <button type="button" class="btn btn-sm" data-envoy-resolve-run="${escapeHtml(run.run_id)}" data-envoy-decision="rejected">Reject</button>
             </div>
           </div>`
        : "";
      const effectsHtml = Array.isArray(run.side_effects) && run.side_effects.length
        ? `<div class="w-inline" style="flex-wrap:wrap;gap:6px;">
             <span class="text-muted" style="font-size:11px;font-weight:600;">Side Effects:</span>
             ${run.side_effects.map((e) => `<a class="pill pill-primary" style="text-decoration:none;font-size:11px;" href="${escapeHtml(e.href ? `${e.href}${e.href.includes("?") ? "&" : "?"}principal=${encodeURIComponent(principal)}` : "#")}">${escapeHtml(e.label)}</a>`).join("")}
           </div>`
        : "";
      const spansHtml = (Array.isArray(spans) ? spans : []).map((sp) => {
        const auditLink = sp.audit_sequence
          ? `<a class="pill mono" style="font-size:10px;text-decoration:none;" href="/audit?principal=${encodeURIComponent(principal)}&trace_id=${encodeURIComponent(run.trace_id)}">Audit #${escapeHtml(sp.audit_sequence)}</a>`
          : "";
        const tok = (sp.usage?.input_tokens || 0) + (sp.usage?.output_tokens || 0);
        return `<div class="w-card" style="padding:8px 10px;background:#fff;border-left:3px solid var(--color-primary,#0369a1);">
          <div class="w-row" style="gap:6px;align-items:center;">
            <span class="pill ${statusTone(sp.decision || sp.status)} mono" style="font-size:10px;">#${escapeHtml(sp.span_seq)} · ${escapeHtml(sp.span_kind)}</span>
            <strong class="mono" style="font-size:11.5px;flex:1;">${escapeHtml(sp.name)}</strong>
            ${auditLink}
            ${tok > 0 ? `<span class="pill mono" style="font-size:10px;">${escapeHtml(tok)} tok</span>` : ""}
            <span class="text-muted mono" style="font-size:10.5px;">${escapeHtml(sp.latency_ms)} ms</span>
          </div>
          <details style="margin-top:4px;font-size:11px;">
            <summary class="text-muted" style="cursor:pointer;">Inspect input / output</summary>
            <pre class="mono" style="margin:4px 0 0;font-size:10.5px;white-space:pre-wrap;max-height:140px;overflow:auto;">${escapeHtml(JSON.stringify({ input: sp.input, output: sp.output }, null, 2))}</pre>
          </details>
        </div>`;
      }).join("");

      traceInspectorEl.innerHTML = `
        <div class="w-row" style="gap:6px;flex-wrap:wrap;align-items:center;">
          <span class="pill ${statusTone(run.status)} mono">${escapeHtml(run.status)}</span>
          <span class="pill mono">${escapeHtml(run.mode)}</span>
          <strong class="mono" style="font-size:12px;">${escapeHtml(run.run_id)}</strong>
          <a class="btn btn-sm" href="/audit?principal=${encodeURIComponent(principal)}&trace_id=${encodeURIComponent(run.trace_id)}">Audit Trail →</a>
        </div>
        <div class="w-inline" style="flex-wrap:wrap;gap:6px;font-size:11px;">
          <span class="pill mono">trace: ${escapeHtml(String(run.trace_id || "").slice(0, 14))}…</span>
          <span class="pill mono">subject: ${escapeHtml(run.subject_id)}</span>
          <span class="pill mono portico-ui-debug">model: ${escapeHtml(run.model_id)}</span>
          <span class="pill mono portico-ui-debug">${escapeHtml(totalTok)} tok · ${escapeHtml(formatMicrosUsd(run.estimated_cost_micros_usd))}</span>
          <span class="pill mono portico-ui-debug">epoch: ${escapeHtml(run.policy_epoch)}</span>
        </div>
        ${hitlHtml}
        <div class="portico-copilot-answer" style="background:#fff;padding:10px;border-radius:6px;border:1px solid var(--border-subtle);">${renderSafeMarkdown(run.answer || run.summary || "No output.")}</div>
        ${effectsHtml}
        <div class="w-stack" style="gap:6px;">
          <strong style="font-size:12px;">Execution Waterfall (${spans.length} spans)</strong>
          ${spansHtml || `<div class="text-muted" style="font-size:11.5px;">No spans recorded.</div>`}
        </div>`;

      for (const btn of traceInspectorEl.querySelectorAll("[data-envoy-resolve-run]")) {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          const rid = btn.getAttribute("data-envoy-resolve-run");
          const dec = btn.getAttribute("data-envoy-decision");
          const r = await fetch(`/api/agent/runs/${encodeURIComponent(rid)}/decision${agentQs()}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ decision: dec }),
          });
          const resData = await r.json().catch(() => ({}));
          if (!r.ok || resData.ok === false) {
            showToast(resData.reason || "Unable to resolve HITL decision");
          } else {
            showToast(`Envoy run ${dec === "approved" ? "approved & resumed" : "rejected"}`);
            await loadRuns();
            await inspectTrace(rid);
          }
        });
      }
    } catch {
      traceInspectorEl.innerHTML = `<div class="pill pill-danger mono">NETWORK_ERROR</div>`;
    }
  };

  const loadRuns = async () => {
    if (!runsListEl) return;
    const params = new URLSearchParams();
    if (principal) params.set("principal", principal);
    if (statusFilterEl?.value && statusFilterEl.value !== "all") params.set("status", statusFilterEl.value);
    if (modeFilterEl?.value && modeFilterEl.value !== "all") params.set("mode", modeFilterEl.value);
    try {
      const res = await fetch(`/api/agent/runs?${params.toString()}`, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      updateEnvoyStats(data.stats, data.provider_mode);
      const runs = Array.isArray(data.runs) ? data.runs : [];
      if (runs.length === 0) {
        runsListEl.innerHTML = `<div class="text-muted" style="font-size:12px;padding:8px;">No Envoy runs recorded yet. Open Envoy chat or click <strong>Run Now</strong> on a 24×7 mandate.</div>`;
        return;
      }
      runsListEl.innerHTML = runs.map((r) => {
        const tok = (r.usage?.input_tokens || 0) + (r.usage?.output_tokens || 0);
        return `<div class="w-card" style="padding:9px 11px;display:flex;flex-direction:column;gap:5px;cursor:pointer;" data-envoy-inspect-run="${escapeHtml(r.run_id)}">
          <div class="w-row" style="gap:6px;align-items:center;">
            <span class="pill ${statusTone(r.status)} mono" style="font-size:10px;">${escapeHtml(r.status)}</span>
            <span class="pill mono" style="font-size:10px;">${escapeHtml(r.mode)}</span>
            <strong style="font-size:12px;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(r.mandate_name || r.trigger_summary || r.run_id)}</strong>
          </div>
          <div class="w-inline" style="justify-content:space-between;font-size:11px;color:var(--fg-muted);">
            <span class="mono">${escapeHtml(r.subject_id)}<span class="portico-ui-debug"> · ${escapeHtml(r.model_id)}</span></span>
            <span class="mono portico-ui-debug">${escapeHtml(tok)} tok · ${escapeHtml(formatMicrosUsd(r.estimated_cost_micros_usd))}</span>
          </div>
        </div>`;
      }).join("");
      for (const row of runsListEl.querySelectorAll("[data-envoy-inspect-run]")) {
        row.addEventListener("click", () => inspectTrace(row.getAttribute("data-envoy-inspect-run")));
      }
    } catch {
      runsListEl.innerHTML = `<div class="text-muted" style="font-size:12px;">Unable to load Envoy runs.</div>`;
    }
  };

  const loadMandates = async () => {
    if (!mandatesListEl) return;
    try {
      const res = await fetch(`/api/agent/mandates${agentQs()}`, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      updateEnvoyStats(data.stats, data.provider_mode);
      const mandates = Array.isArray(data.mandates) ? data.mandates : [];
      if (mandates.length === 0) {
        mandatesListEl.innerHTML = `<div class="text-muted" style="font-size:12px;">No 24×7 mandates configured for this principal yet.</div>`;
        return;
      }
      mandatesListEl.innerHTML = mandates.map((m) => {
        const trig = m.trigger?.kind === "event_subscription"
          ? `Events: ${(m.trigger.event_types || []).join(", ")}`
          : m.trigger?.kind === "cron_schedule"
            ? `Schedule: ${m.trigger.schedule_label || "Periodic"}`
            : "Manual Run-Now";
        const isPaused = m.status === "paused";
        const isRevoked = m.status === "revoked";
        return `<div class="w-card w-stack" style="padding:10px 12px;gap:6px;" data-mandate-id="${escapeHtml(m.mandate_id)}">
          <div class="w-row" style="gap:8px;align-items:center;flex-wrap:wrap;">
            <span class="pill ${statusTone(m.status)} mono" style="font-size:10px;">${escapeHtml(m.status)}</span>
            <strong style="font-size:13px;">${escapeHtml(m.name)}</strong>
            <span class="pill mono" style="font-size:10px;">owner: ${escapeHtml(m.owner_display_name || m.owner_subject)}</span>
            <span class="pill mono" style="font-size:10px;">scope: ${escapeHtml(m.domain_scope)}</span>
            <span class="pill pill-info mono" style="font-size:10px;">${escapeHtml(m.autonomy_tier)}<span class="portico-ui-debug"> · ${escapeHtml(m.model_tier)}</span></span>
            <div style="margin-left:auto;display:flex;gap:6px;">
              <button type="button" class="btn btn-sm btn-primary" data-mandate-run="${escapeHtml(m.mandate_id)}" ${isRevoked ? "disabled" : ""}>Run Now</button>
              <button type="button" class="btn btn-sm" data-mandate-toggle="${escapeHtml(m.mandate_id)}" data-next-status="${isPaused ? "active" : "paused"}" ${isRevoked ? "disabled" : ""}>${isPaused ? "Resume" : "Pause"}</button>
            </div>
          </div>
          <div class="text-muted" style="font-size:12px;">${escapeHtml(m.description)}</div>
          <div class="w-inline" style="gap:10px;font-size:11px;color:var(--fg-muted);flex-wrap:wrap;">
            <span class="mono">${escapeHtml(trig)}</span>
            <span class="mono">delegation: ${escapeHtml(m.delegation_id)}</span>
            <span class="mono">runs: ${escapeHtml(m.total_runs ?? 0)}</span>
          </div>
        </div>`;
      }).join("");

      for (const btn of mandatesListEl.querySelectorAll("[data-mandate-run]")) {
        btn.addEventListener("click", async () => {
          const mid = btn.getAttribute("data-mandate-run");
          btn.disabled = true;
          btn.textContent = "Running…";
          try {
            const r = await fetch(`/api/agent/mandates/${encodeURIComponent(mid)}/run${agentQs()}`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({}),
            });
            const d = await r.json().catch(() => ({}));
            if (!r.ok || d.ok === false) {
              showToast(d.reason || "Mandate execution blocked");
            } else {
              showToast(`Envoy completed 24×7 mandate run (${d.run?.status || "done"})`);
              await loadMandates();
              await loadRuns();
              applyAgentTab("traces", true);
              if (d.run?.run_id) await inspectTrace(d.run.run_id);
            }
          } finally {
            btn.disabled = false;
            btn.textContent = "Run Now";
          }
        });
      }

      for (const btn of mandatesListEl.querySelectorAll("[data-mandate-toggle]")) {
        btn.addEventListener("click", async () => {
          const mid = btn.getAttribute("data-mandate-toggle");
          const nextStatus = btn.getAttribute("data-next-status");
          btn.disabled = true;
          await fetch(`/api/agent/mandates/${encodeURIComponent(mid)}/status${agentQs()}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ status: nextStatus }),
          });
          showToast(`Mandate marked ${nextStatus}`);
          await loadMandates();
        });
      }
    } catch {
      mandatesListEl.innerHTML = `<div class="text-muted" style="font-size:12px;">Unable to load standing mandates.</div>`;
    }
  };

  document.getElementById("envoy-create-mandate-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      name: document.getElementById("mandate-name-input")?.value?.trim() || "",
      domain_scope: document.getElementById("mandate-scope-input")?.value?.trim() || "all",
      trigger_kind: document.getElementById("mandate-trigger-select")?.value || "event_subscription",
      autonomy_tier: document.getElementById("mandate-autonomy-select")?.value || "draft_and_propose",
      model_tier: document.getElementById("mandate-model-select")?.value || "fast",
      instructions: document.getElementById("mandate-instructions-input")?.value?.trim() || "",
    };
    const r = await fetch(`/api/agent/mandates${agentQs()}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || d.ok === false) {
      showToast(d.reason || "Unable to create mandate");
      return;
    }
    e.target.reset();
    showToast(`Activated 24×7 mandate "${payload.name}"`);
    await loadMandates();
  });

  document.getElementById("btn-envoy-dispatch-event")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "Dispatching…";
    try {
      const payload = {
        event_type: document.getElementById("envoy-sim-event-type")?.value || "dq.incident.opened",
        domain_id: document.getElementById("envoy-sim-event-domain")?.value?.trim() || "ig",
        summary: document.getElementById("envoy-sim-event-summary")?.value?.trim() || "Simulated domain event",
      };
      const r = await fetch(`/api/agent/events${agentQs()}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const d = await r.json().catch(() => ({}));
      const count = d.report?.runs_triggered ?? 0;
      showToast(`Event Reactor dispatched '${payload.event_type}' → ${count} autonomous run(s) triggered`);
      await loadMandates();
      await loadRuns();
      const firstRun = d.report?.run_ids?.[0];
      if (firstRun) {
        applyAgentTab("traces", true);
        await inspectTrace(firstRun);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Dispatch Event";
    }
  });

  const loadSchedulerBanner = async () => {
    if (!mandatesListEl) return;
    let bar = document.getElementById("envoy-scheduler-status-bar");
    if (!bar) {
      bar = document.createElement("div");
      bar.id = "envoy-scheduler-status-bar";
      bar.className = "w-card";
      bar.style.cssText =
        "padding:10px 12px;margin-bottom:10px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;";
      mandatesListEl.parentElement?.insertBefore(bar, mandatesListEl);
    }
    try {
      const res = await fetch(`/api/agent/scheduler${agentQs()}`, { cache: "no-store" });
      const s = await res.json().catch(() => ({}));
      if (!res.ok || s.ok === false) {
        bar.innerHTML = `<span class="text-muted" style="font-size:12px;">24×7 Scheduler telemetry unavailable.</span>`;
        return;
      }
      const isPaused = Boolean(s.paused);
      const isEnabled = Boolean(s.enabled);
      const statusPill = !isEnabled
        ? `<span class="pill mono">Disabled</span>`
        : isPaused
          ? `<span class="pill pill-warn mono">Paused</span>`
          : `<span class="pill pill-healthy mono">Running · Every ${escapeHtml(String(s.interval_secs || 60))}s</span>`;
      const nextDue = s.next_due_mandate;
      const countdownText = nextDue
        ? nextDue.is_due_now
          ? `Next due: ${nextDue.name} (due now)`
          : `Next due: ${nextDue.name} in ${Math.max(1, Math.round((nextDue.due_in_secs || 0) / 60))}m`
        : `${s.active_scheduled_mandates || 0} active cron mandates`;
      bar.innerHTML = `
        <div class="w-inline" style="gap:8px;align-items:center;flex-wrap:wrap;">
          <strong style="font-size:12.5px;">24×7 Cron Scheduler</strong>
          ${statusPill}
          <span class="text-muted mono" style="font-size:11px;">Ticks: ${escapeHtml(String(s.total_ticks ?? 0))} · Last runs: ${escapeHtml(String(s.last_runs_executed ?? 0))}</span>
          <span class="text-muted" style="font-size:11.5px;">${escapeHtml(countdownText)}</span>
        </div>
        <div class="w-inline" style="gap:6px;">
          <button type="button" class="btn btn-sm" id="btn-envoy-scheduler-toggle">${isPaused ? "Resume Scheduler" : "Pause Scheduler"}</button>
          <button type="button" class="btn btn-sm btn-primary" id="btn-envoy-scheduler-sweep">Sweep Due Now</button>
        </div>
      `;
      document.getElementById("btn-envoy-scheduler-toggle")?.addEventListener("click", async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true;
        await fetch(`/api/agent/scheduler/toggle${agentQs()}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ paused: !isPaused }),
        });
        showToast(!isPaused ? "24×7 mandate scheduler paused" : "24×7 mandate scheduler resumed");
        await loadSchedulerBanner();
      });
      document.getElementById("btn-envoy-scheduler-sweep")?.addEventListener("click", async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true;
        b.textContent = "Sweeping…";
        try {
          const r = await fetch(`/api/agent/scheduler/toggle${agentQs()}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ sweep_now: true }),
          });
          const d = await r.json().catch(() => ({}));
          const ran = d.sweep_report?.runs_triggered ?? 0;
          showToast(`Scheduler sweep complete (${ran} due mandate run(s) triggered)`);
          await loadSchedulerBanner();
          await loadMandates();
          await loadRuns();
        } finally {
          b.disabled = false;
          b.textContent = "Sweep Due Now";
        }
      });
    } catch {
      bar.innerHTML = `<span class="text-muted" style="font-size:12px;">Unable to reach 24×7 scheduler status.</span>`;
    }
  };

  document.getElementById("btn-envoy-refresh-mandates")?.addEventListener("click", () => {
    loadSchedulerBanner();
    loadMandates();
  });
  document.getElementById("btn-envoy-refresh-runs")?.addEventListener("click", loadRuns);
  statusFilterEl?.addEventListener("change", loadRuns);
  modeFilterEl?.addEventListener("change", loadRuns);

  const initialParams = new URLSearchParams(window.location.search);
  const initialAgentTab = initialParams.get("tab");
  const initialTraceId = initialParams.get("trace_id");
  if (initialAgentTab) applyAgentTab(initialAgentTab, false);
  if (initialTraceId) {
    applyAgentTab("traces", false);
    inspectTrace(initialTraceId);
  }

  loadSchedulerBanner();
  loadMandates();
  loadRuns();
  loadCatalog();
}
