import {
  applyDeclarativeFeatureFlags,
  buildApiHeaders,
  buildApiQuery,
  getActivePrincipal,
  handleNotificationPushedEvent,
  showToast,
} from "./portico-shell-core.js";

const LEADER_HEARTBEAT_INTERVAL_MS = 2500;
const LEADER_STALE_THRESHOLD_MS = 3200;
const LEADER_RESIGN_RECLAIM_DELAY_MS = 120;
const LEADER_INITIAL_PROBE_DELAY_MS = 200;
const LEADER_WATCHDOG_INTERVAL_MS = 4000;
const LEADER_WATCHDOG_STALE_MS = 6000;

/**
 * Wire `/sse/portal` with cross-tab `BroadcastChannel` leader election so only one visible tab
 * maintains an active EventSource while broadcasting revocation, audit, hot-reload, policy,
 * canary, workflow, and pushed notification events to all sibling tabs.
 */
export function wirePortalSse(config = {}) {
  if (typeof window.EventSource !== "function") return;
  const tabId = `tab-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const assetV = document.querySelector('meta[name="portico-asset-v"]')?.content || "1";
  const bc =
    typeof window.BroadcastChannel === "function"
      ? new BroadcastChannel(`portico-portal-sse-v2-${assetV}`)
      : null;
  let es = null;
  let isLeader = false;
  let lastLeaderBeat = 0;
  let heartbeatTimer = null;

  const applyRevocationEvent = (data, via) => {
    const oboBtn = document.getElementById("obo-revoke-btn");
    if (oboBtn && data.delegation_id && oboBtn.dataset.delegation === data.delegation_id) {
      const nextRevoked = Boolean(data.revoked);
      oboBtn.dataset.revoked = String(nextRevoked);
      oboBtn.textContent = nextRevoked ? "Restore OBO" : "Revoke OBO";
      oboBtn.classList.toggle("is-revoked", nextRevoked);
      const pill = document.getElementById("obo-status-pill");
      if (pill) {
        pill.textContent = nextRevoked ? "OBO REVOKED" : `OBO ACTIVE · ${data.delegation_id}`;
        pill.className = nextRevoked ? "pill pill-danger" : "pill pill-warning";
      }
    }
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.revocation_changed", {
        detail: { delegation_id: data.delegation_id, revoked: Boolean(data.revoked), via },
      }),
    );
  };

  const applyAuditEvent = (data) => {
    if (typeof data.audit_count === "number") {
      document.querySelectorAll('[data-badge-topic="portico.event.v1.audit_updated"]').forEach((el) => {
        el.textContent = String(data.audit_count);
      });
    }
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.audit_updated", {
        detail: data || {},
      }),
    );
  };

  const closeSse = () => {
    if (es) {
      try {
        es.close();
      } catch {
        /* ignore */
      }
      es = null;
    }
    if (isLeader && bc) {
      try {
        bc.postMessage({ type: "resign", tabId });
      } catch {
        /* ignore */
      }
    }
    isLeader = false;
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
  };

  const applyWidgetRebuiltEvent = (data) => {
    const widget = data?.widget || "roc-widget";
    const path =
      typeof data?.path === "string" && data.path.startsWith("/static/") ? data.path : "";
    const version = data?.version || Date.now();
    showToast(`Hot-reloaded ${widget} (v${version})`);
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.widget_rebuilt", {
        detail: { widget, path, version },
      }),
    );
    if (path) {
      const sep = path.includes("?") ? "&" : "?";
      import(`${path}${sep}hot=${encodeURIComponent(String(version))}`).catch(() => {
        /* ignore dev hot-reload fetch errors */
      });
    }
  };

  const applyPolicyReloadedEvent = (data) => {
    if (typeof data?.total_policies === "number") {
      document.querySelectorAll('[data-live-policy-count="true"]').forEach((el) => {
        el.textContent = String(data.total_policies);
      });
      const pill = document.getElementById("policies-total-pill");
      if (pill) pill.textContent = `${data.total_policies} Cedar Rules`;
    }
    const actionLabel = data?.action === "rolled_back" ? "Rolled back" : "Hot-reloaded";
    if (data?.slice_id && data?.generation) {
      showToast(`${actionLabel} ${data.slice_id} Cedar policies (v${data.generation})`);
    }
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.policy_reloaded", {
        detail: data || {},
      }),
    );
  };

  const applyCanaryRollbackEvent = (data) => {
    showToast(
      `Canary auto-rollback: ${data?.widget_id || "widget"} reverted to ${data?.to_version || "stable"}`,
    );
    window.dispatchEvent(new CustomEvent("portico:canary-rolled-back", { detail: data || {} }));
  };

  const applyCanaryUpdatedEvent = (data) => {
    window.dispatchEvent(new CustomEvent("portico.event.v1.canary_updated", { detail: data || {} }));
  };

  const applyDatastarPatchEvent = (rawData, via = "sse") => {
    const applied = Boolean(window.porticoHypermedia?.applyDatastarPatch?.(rawData));
    const parsed = window.porticoHypermedia?.parseDatastarPatchElements?.(rawData) || null;
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.datastar_patch_elements", {
        detail: {
          applied,
          via,
          selector: parsed?.selector || "",
          mode: parsed?.mode || "morph",
        },
      }),
    );
  };

  const getCurrentTabTenant = () => {
    const qTenant =
      typeof window !== "undefined" && window.location?.search
        ? new URLSearchParams(window.location.search).get("tenant")
        : "";
    if (qTenant && qTenant.trim()) return qTenant.trim();
    const ds = document.documentElement?.dataset;
    return (ds?.tenant || ds?.tenantId || "production").trim();
  };

  const applyWorkflowUpdatedEvent = (data, via = "sse") => {
    const payload = data && typeof data === "object" ? data : {};
    const eventTenant = typeof payload.tenant_id === "string" ? payload.tenant_id.trim() : "";
    const activeTenant = getCurrentTabTenant();
    const tenantMatches = !eventTenant || eventTenant === activeTenant;

    const openCount =
      typeof payload.open_tasks_count === "number"
        ? payload.open_tasks_count
        : typeof payload.open_tasks === "number"
          ? payload.open_tasks
          : typeof payload.open_task_count === "number"
            ? payload.open_task_count
            : null;
    if (tenantMatches && openCount !== null) {
      document
        .querySelectorAll(
          '[data-badge-topic="portico.event.v1.workflow_updated"], [data-workflow-open-count], [data-nav-id="workflows"] .portico-nav-badge, [data-nav-id="workflows"] .side-nav-badge',
        )
        .forEach((el) => {
          el.textContent = String(openCount);
        });
    }
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.workflow_updated", {
        detail: { ...payload, via },
      }),
    );
  };

  const applyNotificationPushedEvent = (data, via = "sse") => {
    handleNotificationPushedEvent(data, {
      via,
      principal: getActivePrincipal(config),
      doc: document,
      win: window,
    });
  };

  const applyFeatureFlagsUpdatedEvent = (data, via = "sse") => {
    const payload = data && typeof data === "object" ? data : {};
    const qs = buildApiQuery(config);
    const hdrs = buildApiHeaders(config);
    fetch(`/api/feature-flags${qs}`, { cache: "no-store", headers: hdrs })
      .then((res) => (res.ok ? res.json() : null))
      .then((body) => {
        if (body && body.flags && typeof body.flags === "object") {
          window.__porticoFeatureFlags = { ...body.flags };
          applyDeclarativeFeatureFlags(window.__porticoFeatureFlags, document);
        }
        window.dispatchEvent(
          new CustomEvent("portico.event.v1.feature_flags_updated", {
            detail: { ...payload, flags: window.__porticoFeatureFlags || {}, via },
          }),
        );
      })
      .catch(() => {
        window.dispatchEvent(
          new CustomEvent("portico.event.v1.feature_flags_updated", {
            detail: { ...payload, via },
          }),
        );
      });
    if (payload.flag_key) {
      showToast(`Feature flag '${payload.flag_key}' ${payload.action || "updated"}`);
    }
  };

  const openSseAsLeader = () => {
    if (es || document.visibilityState === "hidden") return;
    isLeader = true;
    lastLeaderBeat = Date.now();
    try {
      es = new EventSource("/sse/portal");
    } catch {
      isLeader = false;
      return;
    }
    es.addEventListener("revocation_changed", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyRevocationEvent(data, "sse");
        bc?.postMessage({ type: "revocation_changed", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("audit_updated", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyAuditEvent(data);
        bc?.postMessage({ type: "audit_updated", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("widget_rebuilt", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyWidgetRebuiltEvent(data);
        bc?.postMessage({ type: "widget_rebuilt", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("policy_reloaded", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyPolicyReloadedEvent(data);
        bc?.postMessage({ type: "policy_reloaded", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("canary_rolled_back", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyCanaryRollbackEvent(data);
        bc?.postMessage({ type: "canary_rolled_back", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("canary_updated", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyCanaryUpdatedEvent(data);
        bc?.postMessage({ type: "canary_updated", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("datastar-patch-elements", (ev) => {
      try {
        const rawData = typeof ev.data === "string" ? ev.data : "";
        if (!rawData) return;
        applyDatastarPatchEvent(rawData, "sse");
        bc?.postMessage({ type: "datastar_patch_elements", tabId, data: rawData });
      } catch {
        /* ignore malformed datastar patch payload */
      }
    });
    es.addEventListener("workflow_updated", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyWorkflowUpdatedEvent(data, "sse");
        bc?.postMessage({ type: "workflow_updated", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("notification_pushed", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyNotificationPushedEvent(data, "sse");
        bc?.postMessage({ type: "notification_pushed", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    es.addEventListener("feature_flags_updated", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        applyFeatureFlagsUpdatedEvent(data, "sse");
        bc?.postMessage({ type: "feature_flags_updated", tabId, data });
      } catch {
        /* ignore malformed sse payload */
      }
    });
    if (bc) {
      bc.postMessage({ type: "leader_beat", tabId });
      heartbeatTimer = setInterval(() => {
        if (isLeader && es) {
          bc.postMessage({ type: "leader_beat", tabId });
        }
      }, LEADER_HEARTBEAT_INTERVAL_MS);
    }
  };

  const tryClaimLeadership = () => {
    if (document.visibilityState === "hidden") return;
    if (!bc) {
      openSseAsLeader();
      return;
    }
    const now = Date.now();
    if (now - lastLeaderBeat > LEADER_STALE_THRESHOLD_MS) {
      openSseAsLeader();
    }
  };

  if (bc) {
    bc.addEventListener("message", (ev) => {
      const msg = ev.data || {};
      if (msg.tabId === tabId) return;
      if (msg.type === "leader_beat") {
        lastLeaderBeat = Date.now();
        if (isLeader && msg.tabId < tabId) {
          closeSse();
        }
      } else if (msg.type === "resign") {
        lastLeaderBeat = 0;
        if (document.visibilityState !== "hidden") {
          setTimeout(tryClaimLeadership, LEADER_RESIGN_RECLAIM_DELAY_MS);
        }
      } else if (msg.type === "revocation_changed" && msg.data) {
        applyRevocationEvent(msg.data, "broadcast-channel");
      } else if (msg.type === "audit_updated" && msg.data) {
        applyAuditEvent(msg.data);
      } else if (msg.type === "widget_rebuilt" && msg.data) {
        applyWidgetRebuiltEvent(msg.data);
      } else if (msg.type === "policy_reloaded" && msg.data) {
        applyPolicyReloadedEvent(msg.data);
      } else if (msg.type === "canary_rolled_back" && msg.data) {
        applyCanaryRollbackEvent(msg.data);
      } else if (msg.type === "canary_updated" && msg.data) {
        applyCanaryUpdatedEvent(msg.data);
      } else if (msg.type === "datastar_patch_elements" && typeof msg.data === "string") {
        applyDatastarPatchEvent(msg.data, "broadcast-channel");
      } else if (msg.type === "workflow_updated" && msg.data) {
        applyWorkflowUpdatedEvent(msg.data, "broadcast-channel");
      } else if (msg.type === "notification_pushed" && msg.data) {
        applyNotificationPushedEvent(msg.data, "broadcast-channel");
      } else if (msg.type === "feature_flags_updated" && msg.data) {
        applyFeatureFlagsUpdatedEvent(msg.data, "broadcast-channel");
      }
    });
    bc.postMessage({ type: "probe_leader", tabId });
    setTimeout(tryClaimLeadership, LEADER_INITIAL_PROBE_DELAY_MS);
    setInterval(() => {
      if (
        !isLeader &&
        document.visibilityState !== "hidden" &&
        Date.now() - lastLeaderBeat > LEADER_WATCHDOG_STALE_MS
      ) {
        tryClaimLeadership();
      }
    }, LEADER_WATCHDOG_INTERVAL_MS);
  } else {
    openSseAsLeader();
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      closeSse();
    } else {
      tryClaimLeadership();
    }
  });
  window.addEventListener("pagehide", () => {
    closeSse();
    bc?.close();
  });
  window.addEventListener("beforeunload", () => {
    closeSse();
    bc?.close();
  });
}
