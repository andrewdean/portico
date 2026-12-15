/**
 * Portico Portal Framework — Composable Portal Shell Entry Point
 * Auto-bootstraps when loaded in a browser document (`typeof document !== "undefined"`),
 * reading optional `<script id="portico-shell-config" type="application/json">` configuration.
 */
import { registerSharedStylesheet } from "@roc-forge/wc";
import "@portico/render-slot";
import "@portico/split-pane";
import { bus } from "@portico/bus-replay";
import { initPortalTelemetry } from "@portico/telemetry";
import { createI18n } from "@portico/i18n";
import { tableFromIPC } from "@portico/apache-arrow";
import { setArrowIpcDecoder } from "@portico/arrow-bus";

import {
  applyDeclarativeFeatureFlags,
  buildApiHeaders,
  buildApiQuery,
  buildPortalHref,
  escapeHtml,
  getActivePrincipal,
  getActiveTenant,
  getFeatureFlags,
  getPortalContext,
  installW3cTraceparentFetchHook,
  isFeatureEnabled,
  normalizeShellConfig,
  postJson,
  readShellConfig,
  refreshMainFragment,
  renderSafeMarkdown,
  showToast,
} from "./portico-shell-core.js";
import { wirePortalSse } from "./portico-shell-sse.js";
import {
  wireMobileNavDialog,
  wireOfflineSyncQueue,
  wirePreferencesAndShellUx,
  wirePresenceHeartbeat,
  wireSessionExpiryBanner,
} from "./portico-shell-prefs.js";
import {
  enhanceSlot,
  initComposableWorkspace,
  initHomeTabbedWorkspace,
} from "./portico-shell-workspace.js";
import {
  wireAgentsConsole,
  wireAuditLiveConsole,
  wireImpersonationControls,
  wireJwtBearerMode,
  wireOpsConsole,
  wirePlatformInspector,
  wirePolicyPlayground,
} from "./portico-shell-governance.js";
import {
  wireContextualCopilot,
  wireDemoGuideDrawer,
  wireDevHarnessDrawer,
  wireNotificationCenter,
  wireShellControls,
} from "./portico-shell-drawers.js";
import { initPersonaAndWorkflows } from "./portico-shell-persona.js";
import { initPorticoHypermedia } from "./portico-hypermedia.js";

const DEFAULT_RUM_FLUSH_INTERVAL_MS = 5000;
const INITIAL_RUM_FLUSH_DELAY_MS = 800;

export {
  applyDeclarativeFeatureFlags,
  buildApiHeaders,
  buildApiQuery,
  buildPortalHref,
  getActivePrincipal,
  getActiveTenant,
  getFeatureFlags,
  getPortalContext,
  isFeatureEnabled,
  normalizeShellConfig,
  postJson,
  readShellConfig,
};

/**
 * Bootstrap the Portico Portal Shell with optional programmatic config overrides merged over
 * `<script id="portico-shell-config" type="application/json">`.
 */
export async function bootstrapPortalShell(configOverride) {
  const baseConfig = readShellConfig();
  const config =
    configOverride && typeof configOverride === "object"
      ? normalizeShellConfig({ ...baseConfig, ...configOverride })
      : baseConfig;

  // Expose replay-buffered bus, feature flags, and zero-dep i18n helper globally.
  window.__porticoBus = bus;
  window.__porticoFeatureFlags = { ...(config.featureFlags || {}) };
  applyDeclarativeFeatureFlags(window.__porticoFeatureFlags, document);
  const porticoI18n = createI18n({ locale: document.documentElement.lang || "en-US" });
  window.__porticoI18n = porticoI18n;

  // Distributed Client -> BFF W3C traceparent propagation for same-origin /api/ and /mfe/ calls.
  installW3cTraceparentFetchHook(window);

  // Register real Apache Arrow IPC decoder before any pure-Roc widget mounts.
  setArrowIpcDecoder(tableFromIPC);

  window.__porticoTelemetry = initPortalTelemetry({
    endpoint: config.telemetryEndpoint || "/api/telemetry/rum",
    flushIntervalMs: DEFAULT_RUM_FLUSH_INTERVAL_MS,
  });

  wireOfflineSyncQueue(config);

  const assetV =
    document.querySelector('meta[name="portico-asset-v"]')?.getAttribute("content") || "1";
  const q = `?v=${encodeURIComponent(assetV)}`;
  const sheetUrl = config.sharedStylesheetUrl || "/static/styles/portal.css";

  try {
    const res = await fetch(`${sheetUrl}${q}`, { cache: "no-store" });
    if (res.ok) registerSharedStylesheet("portico-base", await res.text());
  } catch {
    registerSharedStylesheet("portico-base", "");
  }

  document.querySelectorAll("portico-slot, portico-iframe-slot").forEach((slot) =>
    enhanceSlot(slot, { config }),
  );

  // Initialize hypermedia morph driver BEFORE wiring SSE and drawers/consoles so `window.porticoHypermedia`
  // is guaranteed ready for initial fragment hydration and live `datastar-patch-elements` frames.
  initPorticoHypermedia(document);
  initComposableWorkspace(config);
  initHomeTabbedWorkspace(config);
  wireShellControls(config);
  wireJwtBearerMode(config);
  wirePortalSse(config);
  wirePlatformInspector(config);
  wirePreferencesAndShellUx(config, porticoI18n);
  wireImpersonationControls(config);
  wireNotificationCenter(config);
  wireContextualCopilot(config);
  wireAuditLiveConsole(config);
  wireOpsConsole(config);
  wirePolicyPlayground(config);
  wireAgentsConsole(config);
  wireDevHarnessDrawer(config);
  wireDemoGuideDrawer(config);
  initPersonaAndWorkflows(config);

  let entries = Array.isArray(config.defaultWidgetEntries)
    ? [...config.defaultWidgetEntries]
    : [];
  try {
    const raw = document.getElementById("portico-widget-entries")?.textContent;
    const parsed = raw ? JSON.parse(raw) : null;
    if (Array.isArray(parsed) && parsed.length > 0) {
      entries = parsed.filter((e) => typeof e === "string" && e.startsWith("/"));
    }
  } catch {
    // Fallback to configured defaultWidgetEntries.
  }

  const loadModuleEntry = (entry, versionTag) => {
    const sep = entry.includes("?") ? "&" : "?";
    const t0 = performance.now();
    return import(`${entry}${sep}v=${encodeURIComponent(versionTag)}`).then((mod) => {
      const stem = entry.split("/").pop()?.replace(/\.js.*$/, "") || entry;
      window.__porticoTelemetry?.recordMount?.(stem, performance.now() - t0, { kind: "esm-bundle" });
      return mod;
    });
  };

  await Promise.all(
    entries.map((entry) =>
      loadModuleEntry(entry, assetV).catch((err) => {
        console.warn(`[portico-portal] failed loading widget module ${entry}:`, err);
        window.__porticoTelemetry?.recordError?.(
          entry,
          "ERR_MODULE_LOAD",
          String(err?.message ?? err),
        );
        // Fail closed ONLY slots whose module failed to load, leaving sibling portlets untouched.
        const stem = entry.split("/").pop()?.replace(/\.js.*$/, "").toLowerCase() || "";
        document.querySelectorAll("portico-slot").forEach((slot) => {
          const widgetId = (slot.getAttribute("widget-id") || "").replace(/-/g, "").toLowerCase();
          const childTag = (slot.querySelector(".portico-slot-content > *")?.tagName || "")
            .replace(/^portico-/i, "")
            .replace(/-/g, "")
            .toLowerCase();
          if (stem && (stem.includes(widgetId) || (childTag && stem.includes(childTag)))) {
            slot.porticoFailClosed?.({
              code: "ERR_MODULE_LOAD",
              message: `Widget bundle failed to load: ${String(err?.message ?? err)}`,
              endpoint: entry,
              onRetry: () => loadModuleEntry(entry, `${assetV}-${Date.now()}`),
            });
          }
        });
      }),
    ),
  );

  // Flush initial widget mount RUM batch quickly so `/ops` shows live telemetry right away.
  setTimeout(() => window.__porticoTelemetry?.flush?.(), INITIAL_RUM_FLUSH_DELAY_MS);

  wireMobileNavDialog();
  wirePresenceHeartbeat(config);
  wireSessionExpiryBanner(config);
  wireStewardshipActions(config);
  wireQaPrePostDeflection(config);
  wireMetadataReviewKeyboardShortcuts();
  wireContextualRequestAccessModal(config);
  wireMarketplacePublishPreflight(config);
  wireDemandBoardViewToggle();
  wireHomeQuickApproveDrawer(config);
  wireWeeklyDigestModal(config);
  wireCompositeBindingBuilder();
}

function wireStewardshipActions(config) {
  if (window.__porticoStewardshipWired) return;
  window.__porticoStewardshipWired = true;

  document.addEventListener("click", async (ev) => {
    const btn = ev.target?.closest?.("[data-stewardship-action]");
    if (!btn) return;
    ev.preventDefault();
    const action = btn.getAttribute("data-stewardship-action");
    const principal =
      btn.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      "";
    const qs = `?principal=${encodeURIComponent(principal)}`;
    let url = "";
    let body = {};

    if (action === "approve-term") {
      const id = btn.getAttribute("data-term-id");
      url = `/api/glossary/terms/${encodeURIComponent(id)}/approve${qs}`;
      body = { status: "approved" };
    } else if (action === "ai-draft") {
      url = `/api/stewardship/suggestions/ai-draft${qs}`;
      const dom = btn.getAttribute("data-domain-id") || "";
      const assetId = btn.getAttribute("data-asset-id") || "";
      body = {};
      if (dom && dom !== "all") body.domain_id = dom;
      if (assetId) body.asset_id = assetId;
    } else if (action === "batch-approve") {
      url = `/api/stewardship/suggestions/batch-approve${qs}`;
      const dom = btn.getAttribute("data-domain-id") || "";
      body = dom && dom !== "all" ? { domain_id: dom, min_confidence: 85 } : { min_confidence: 85 };
    } else if (action === "review-suggestion") {
      const id = btn.getAttribute("data-suggestion-id");
      const decision = btn.getAttribute("data-decision") || "accepted";
      url = `/api/stewardship/suggestions/${encodeURIComponent(id)}/review${qs}`;
      body = { decision };
    } else if (action === "resolve-collision") {
      const id = btn.getAttribute("data-collision-id") || "";
      const mode = btn.getAttribute("data-resolve-mode") || "distinguish_perspectives";
      const canonicalTermId = btn.getAttribute("data-canonical-term-id") || "";
      url = `/api/glossary/collisions/${encodeURIComponent(id)}/resolve${qs}`;
      body = { mode, canonical_term_id: canonicalTermId || null };
    } else if (action === "triage-incident") {
      const id = btn.getAttribute("data-incident-id");
      const status = btn.getAttribute("data-status") || "triaged";
      url = `/api/stewardship/dq-incidents/${encodeURIComponent(id)}/triage${qs}`;
      body = { status };
    } else if (action === "link-work") {
      const id = btn.getAttribute("data-incident-id");
      const provider = btn.getAttribute("data-provider") || "servicenow";
      url = `/api/stewardship/dq-incidents/${encodeURIComponent(id)}/work-link${qs}`;
      body = { provider, project_key: provider === "jira" ? "DATAENG" : "INC", assignee: "diana" };
    } else if (action === "simulate-work-webhook") {
      url = "/api/stewardship/webhooks/work-tracker";
      body = {
        tenant: getActiveTenant(config) || "production",
        provider: btn.getAttribute("data-provider") || "servicenow",
        external_key: btn.getAttribute("data-external-key") || "",
        external_status: "Resolved",
      };
    } else if (action === "promote-cluster-demand") {
      url = `/api/stewardship/dq-clusters/promote-demand${qs}`;
      body = {
        error_signature: btn.getAttribute("data-signature") || "",
        asset_id: btn.getAttribute("data-asset-id") || "",
        asset_name: btn.getAttribute("data-asset-name") || "",
        domain_id: btn.getAttribute("data-domain-id") || "",
        sample_title: btn.getAttribute("data-sample-title") || "",
        dq_dimension: btn.getAttribute("data-dimension") || "Freshness",
        occurrence_count: Number(btn.getAttribute("data-occurrence-count") || 2),
      };
    } else if (action === "run-mandate") {
      const mandateId = btn.getAttribute("data-mandate-id") || "metadata_completeness";
      const dom = btn.getAttribute("data-domain-id") || "";
      const domQs = dom && dom !== "all" ? `&domain=${encodeURIComponent(dom)}` : "";
      url = `/api/stewardship/mandates/${encodeURIComponent(mandateId)}/run${qs}${domQs}`;
      body = {};
    } else {
      return;
    }

    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Working...";
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(body),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showToast(data.error || `Request failed (HTTP ${resp.status})`);
        btn.disabled = false;
        btn.textContent = origText;
        return;
      }
      if (action === "ai-draft") {
        const count = Number(data.created_count || 0);
        showToast(
          count > 0
            ? `Envoy drafted ${count} metadata suggestion${count === 1 ? "" : "s"} for review`
            : "No new metadata gaps found in this scope",
        );
      } else if (action === "resolve-collision") {
        showToast(`Resolved glossary collision (${String(body.mode || "harmonized").replace(/_/g, " ")})`);
      } else if (action === "batch-approve") {
        const count = Number(data.approved_count || 0);
        showToast(`Batch-approved ${count} high-confidence suggestion${count === 1 ? "" : "s"}`);
      } else if (action === "review-suggestion") {
        showToast(`Suggestion marked ${body.decision || "updated"}`);
      } else if (action === "approve-term") {
        showToast("Glossary term approved");
      } else if (action === "simulate-work-webhook") {
        showToast(`Webhook synced ${body.external_key} → incident advanced to Mitigated`);
      } else if (action === "promote-cluster-demand") {
        const demId = data?.demand_item?.demand_id || "";
        showToast(
          demId
            ? `Promoted recurring cluster to Delivery backlog (${demId})`
            : "Promoted recurring cluster to Delivery backlog",
        );
      } else if (action === "run-mandate") {
        const sum = data?.sweep?.summary || `${data?.mandate_label || "Mandate"} completed`;
        const trace = data?.trace_id ? ` · Trace ${String(data.trace_id).slice(0, 10)}` : "";
        showToast(`${sum}${trace}`);
      } else {
        showToast("Stewardship update saved");
      }
      await refreshMainFragment();
    } catch (err) {
      showToast(`Stewardship action failed: ${err?.message || err}`);
      btn.disabled = false;
      btn.textContent = origText;
    }
  });

  // Column-level "Flag" trigger on Catalog Schema rows -> opens inline popover pre-selected to that column
  document.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-open-flag-column]");
    if (!btn) return;
    ev.preventDefault();
    const targetVal = btn.getAttribute("data-open-flag-column") || "description";
    const panel = document.querySelector("[data-flag-metadata-panel]");
    if (!panel) return;
    // Switch to Overview tab if the panel sits inside a hidden tabpanel
    const tabPanel = panel.closest?.("[data-catalog-panel]");
    if (tabPanel && tabPanel.hidden) {
      const overviewTab = document.querySelector('#portico-cat-tab-overview, [data-catalog-tab="overview"]');
      if (overviewTab) overviewTab.click();
    }
    panel.open = true;
    const sel = panel.querySelector('select[name="target_field"]');
    if (sel) sel.value = targetVal;
    panel.scrollIntoView({ behavior: "smooth", block: "center" });
    const noteEl = panel.querySelector('textarea[name="note"]');
    if (noteEl) noteEl.focus();
  });

  // Transparent Envoy AI Assist triggers: always open the Envoy chat drawer so Envoy shows
  // its working and presents a cleanly separated Proposal Card for explicit Accept / Dismiss.
  const highlightAcceptedField = (el) => {
    if (!el) return;
    el.classList.remove("portico-envoy-accepted-highlight");
    void el.offsetWidth;
    el.classList.add("portico-envoy-accepted-highlight");
    window.setTimeout(() => el.classList.remove("portico-envoy-accepted-highlight"), 2000);
  };

  const findEnvoyOutput = (key) =>
    Array.from(document.querySelectorAll("[data-envoy-output]")).find(
      (el) => el.getAttribute("data-envoy-output") === key,
    ) || null;

  const persistAcceptedAdvisory = async (principal, payload) => {
    const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
    const resp = await fetch(`/api/stewardship/advisories/accept${qs}`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    const adv = data.advisory || {};
    return {
      ...adv,
      workflow_id: data.workflow_id || adv.activation_workflow_id || null,
      workflow_href: data.workflow_href || null,
    };
  };

  const renderAcceptedAdvisory = (outEl, heading, proposedText, metaText = "Accepted") => {
    if (!outEl) return;
    outEl.style.display = "block";
    outEl.className = "portico-card portico-copilot-answer";
    outEl.style.padding = "10px 12px";
    outEl.style.background = "var(--bg-subtle, #f8fafc)";
    outEl.style.borderLeft = "3px solid var(--success-600, #059669)";
    outEl.dataset.envoyAdvisoryPersisted = "true";
    outEl.innerHTML = `<div style="font-size:11px;font-weight:700;text-transform:uppercase;margin-bottom:4px;color:var(--success-600,#059669);">${escapeHtml(heading)} · ${escapeHtml(metaText)}</div>${renderSafeMarkdown(String(proposedText))}`;
    highlightAcceptedField(outEl);
    window.setTimeout(() => {
      outEl.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 360);
  };

  // Hydrate SSR-persisted Envoy advisory Markdown bodies cleanly on initial load & tab morphs
  const hydratePersistedEnvoyMarkdown = () => {
    document.querySelectorAll("[data-envoy-markdown='true']").forEach((el) => {
      if (el.dataset.envoyMdHydrated === "1") return;
      const raw = el.textContent || "";
      if (!raw.trim()) return;
      el.dataset.envoyMdHydrated = "1";
      el.style.whiteSpace = "normal";
      el.innerHTML = renderSafeMarkdown(raw);
    });
  };
  hydratePersistedEnvoyMarkdown();
  document.addEventListener("portico:morphed", hydratePersistedEnvoyMarkdown);

  document.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-envoy-assist]");
    if (!btn) return;
    ev.preventDefault();
    const kind = btn.getAttribute("data-envoy-assist") || "";
    const principal =
      btn.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      "";
    const origText = btn.textContent;

    const launchInDrawer = (detail) => {
      btn.disabled = true;
      btn.textContent = "Working in Envoy…";
      window.dispatchEvent(
        new CustomEvent("portico.cmd.v1.envoy_assist", {
          detail: {
            ...detail,
            onComplete: () => {
              btn.disabled = false;
              btn.textContent = origText;
            },
          },
        }),
      );
    };

    if (kind === "glossary_term_draft") {
      const form = btn.closest("form");
      const nameInput = form?.querySelector?.('[name="name"]');
      const defArea = form?.querySelector?.('textarea[name="definition"]');
      const termName =
        (nameInput && String(nameInput.value || "").trim()) ||
        btn.getAttribute("data-term-name") ||
        "";
      if (!termName) {
        showToast("Enter a Business Term Name first so Envoy can draft its definition.");
        nameInput?.focus();
        return;
      }
      const domSel = form?.querySelector?.('[name="domain_id"]');
      const domainId =
        (domSel && String(domSel.value || "").trim()) ||
        btn.getAttribute("data-domain-id") ||
        "enterprise";
      const entityId = btn.getAttribute("data-entity-id") || termName;
      const currentDef = String(defArea?.value || "").trim();
      const domainSuffix = domainId && domainId !== "all" && domainId !== "enterprise" ? ` (${domainId})` : "";
      launchInDrawer({
        kind: "metadata_draft",
        domain_id: domainId,
        entity_id: entityId,
        userLabel: currentDef
          ? `Refine business glossary definition for "${termName}"${domainSuffix}`
          : `Draft business glossary definition for "${termName}"${domainSuffix}`,
        proposalTitle: "Proposed Glossary Definition",
        targetKind: "textarea",
        acceptLabel: "Accept & Fill Definition",
        prompt: currentDef
          ? `Refine this enterprise business glossary definition for "${termName}" in domain "${domainId}" into a concise, authoritative 1-2 sentence definition. Current draft: ${currentDef}`
          : `Draft a concise, authoritative 1-2 sentence enterprise business glossary definition for the term "${termName}" in domain "${domainId}".`,
        context: { term_name: termName, domain_id: domainId, current_definition: currentDef },
        onAccept: (proposedValue) => {
          if (defArea) {
            defArea.value = proposedValue;
            defArea.dispatchEvent(new Event("input", { bubbles: true }));
            defArea.focus();
            highlightAcceptedField(defArea);
          }
          showToast("Applied accepted definition to form — click Save when ready");
        },
      });
    } else if (kind === "glossary_collision") {
      const collisionId = btn.getAttribute("data-collision-id") || "";
      const sharedToken = btn.getAttribute("data-shared-token") || "";
      const termA = btn.getAttribute("data-term-a") || "";
      const termB = btn.getAttribute("data-term-b") || "";
      launchInDrawer({
        kind: "glossary_collision",
        entity_id: collisionId,
        userLabel: `Propose harmonization for colliding "${sharedToken}" terms`,
        proposalTitle: "Proposed Harmonization",
        targetKind: "advisory",
        acceptLabel: "Accept & Save Proposal",
        prompt: `Compare these two colliding business glossary terms sharing "${sharedToken}" and recommend which resolution mode to pick (Distinguish Perspectives in Search Lexicon, Merge into Canonical, Link as Synonyms, or Deprecate Duplicate) with a 2-sentence rationale.\nTerm A: ${termA}\nTerm B: ${termB}`,
        context: { collision_id: collisionId, shared_token: sharedToken, term_a: termA, term_b: termB },
        onAccept: async (proposedValue) => {
          const saved = await persistAcceptedAdvisory(principal, {
            kind: "glossary_collision",
            entity_id: collisionId,
            title: "Accepted Envoy Harmonization Proposal",
            body: proposedValue,
          });
          const out = findEnvoyOutput(`collision-${collisionId}`);
          const meta = saved?.accepted_by_display ? `Accepted by ${saved.accepted_by_display}` : "Saved";
          renderAcceptedAdvisory(out, "Accepted Envoy Harmonization Proposal", proposedValue, meta);
          showToast("Saved Envoy harmonization proposal to this collision");
          return { closeDrawer: true };
        },
      });
    } else if (kind === "demand_triage") {
      const form = btn.closest("form");
      const title = String(form?.querySelector?.('[name="title"]')?.value || "").trim();
      const desc = String(form?.querySelector?.('[name="description"]')?.value || "").trim();
      const reqDom = String(form?.querySelector?.('[name="requesting_domain_id"]')?.value || "ig").trim();
      const targetDom = String(form?.querySelector?.('[name="primary_domain_id"]')?.value || "ig").trim();
      if (!title) {
        showToast("Enter a Demand title first so Envoy can check for duplicates and dependencies.");
        form?.querySelector?.('[name="title"]')?.focus();
        return;
      }
      launchInDrawer({
        kind: "demand_triage",
        domain_id: targetDom,
        entity_id: title,
        userLabel: `Check duplicates & dependencies for "${title}" (${reqDom} → ${targetDom})`,
        proposalTitle: "Proposed Duplicate & Dependency Check",
        targetKind: "advisory",
        acceptLabel: "Accept & Attach to Form",
        prompt: `Analyze this proposed data demand request ("${title}", from ${reqDom} to ${targetDom}): check for potential duplicates, identify downstream/upstream domains to tag, and recommend priority & effort sizing in 3 concise bullets.\nDetails: ${desc}`,
        context: { title, description: desc, requesting_domain_id: reqDom, primary_domain_id: targetDom },
        onAccept: (proposedValue) => {
          const out = form?.querySelector?.('[data-envoy-output="demand-submit"]');
          renderAcceptedAdvisory(out, "Envoy Duplicate & Dependency Check", proposedValue, "Attached to draft");
          showToast("Attached Envoy duplicate & dependency check to your demand draft");
          return { closeDrawer: true };
        },
      });
    } else if (kind === "qa_draft_answer") {
      const qid = btn.getAttribute("data-question-id") || "";
      const qTitle = btn.getAttribute("data-question-title") || "";
      const qBody = btn.getAttribute("data-question-body") || "";
      const domainId = btn.getAttribute("data-domain-id") || "all";
      const targetId = btn.getAttribute("data-target-textarea") || "";
      launchInDrawer({
        kind: "qa_draft_answer",
        domain_id: domainId,
        entity_id: qid,
        userLabel: `Draft answer for Q&A: "${qTitle}"`,
        proposalTitle: "Proposed Q&A Answer",
        targetKind: "textarea",
        acceptLabel: "Accept & Fill Answer",
        prompt: `Draft a concise, authoritative answer for this enterprise data governance Q&A question in domain "${domainId}". Cite relevant glossary terms or datasets if known.\nTitle: ${qTitle}\nQuestion: ${qBody}`,
        context: { question_id: qid, title: qTitle, question_text: qBody, domain_id: domainId },
        onAccept: (proposedValue) => {
          const area = targetId ? document.getElementById(targetId) : null;
          if (area) {
            area.value = proposedValue;
            area.dispatchEvent(new Event("input", { bubbles: true }));
            area.focus();
            highlightAcceptedField(area);
          }
          showToast("Applied accepted answer draft — review and click Post Answer");
        },
      });
    } else if (kind === "compliance_brief") {
      const domainId = btn.getAttribute("data-domain-id") || "all";
      launchInDrawer({
        kind: "compliance_brief",
        domain_id: domainId,
        entity_id: domainId,
        userLabel: `Generate executive compliance gap brief (${domainId})`,
        proposalTitle: "Executive Compliance Brief",
        targetKind: "advisory",
        acceptLabel: "Accept & Save Brief",
        prompt: `Generate a concise executive 6-pillar compliance readiness brief for domain "${domainId}" summarizing key remediation actions across Metadata, Privacy, Risk, AI Governance, Retention, and Classification.`,
        context: { domain_id: domainId },
        onAccept: async (proposedValue) => {
          const saved = await persistAcceptedAdvisory(principal, {
            kind: "compliance_brief",
            entity_id: domainId,
            title: "Accepted Envoy Executive Compliance Brief",
            body: proposedValue,
          });
          const out = findEnvoyOutput("compliance-brief");
          const meta = saved?.accepted_by_display ? `Accepted by ${saved.accepted_by_display}` : "Saved";
          renderAcceptedAdvisory(out, "Accepted Envoy Executive Compliance Brief", proposedValue, meta);
          showToast("Saved Envoy executive compliance brief to Compliance Scorecard");
          return { closeDrawer: true };
        },
      });
    } else if (kind === "dq_cluster_triage") {
      const sig = btn.getAttribute("data-signature") || "";
      const assetName = btn.getAttribute("data-asset-name") || "";
      const sampleTitle = btn.getAttribute("data-sample-title") || "";
      const dim = btn.getAttribute("data-dimension") || "";
      launchInDrawer({
        kind: "dq_cluster_triage",
        entity_id: sig,
        userLabel: `Root-cause triage for "${sampleTitle}" (${assetName})`,
        proposalTitle: "Proposed Root-Cause Triage",
        targetKind: "advisory",
        acceptLabel: "Accept & Save Triage",
        prompt: `Analyze recurring DQ error cluster "${sampleTitle}" on asset "${assetName}" (dimension: ${dim}, signature: ${sig}). Provide a concise root-cause hypothesis and permanent engineering remediation checklist.`,
        context: { signature: sig, asset_name: assetName, sample_title: sampleTitle, dq_dimension: dim },
        onAccept: async (proposedValue) => {
          const saved = await persistAcceptedAdvisory(principal, {
            kind: "dq_cluster_triage",
            entity_id: sig,
            title: "Accepted Envoy Root-Cause Triage",
            body: proposedValue,
          });
          const out = findEnvoyOutput(`cluster-${sig}`);
          const meta = saved?.accepted_by_display ? `Accepted by ${saved.accepted_by_display}` : "Saved";
          renderAcceptedAdvisory(out, "Accepted Envoy Root-Cause Triage", proposedValue, meta);
          showToast("Saved Envoy root-cause triage to Recurring Error Patterns");
          return { closeDrawer: true };
        },
      });
    } else if (kind === "dq_blind_spot_rules") {
      const assetId = btn.getAttribute("data-asset-id") || "";
      const assetName = btn.getAttribute("data-asset-name") || "";
      const missingDims = btn.getAttribute("data-missing-dims") || "";
      launchInDrawer({
        kind: "dq_blind_spot_rules",
        entity_id: assetId,
        userLabel: `Propose DQ rules for "${assetName}" (missing: ${missingDims})`,
        proposalTitle: "Proposed DQ Rules",
        targetKind: "advisory",
        acceptLabel: "Accept & Save DQ Rules",
        prompt: `Propose 3 concrete ODCS/DQ automated assertions to close missing quality coverage dimensions (${missingDims}) for "${assetName}" (${assetId}).`,
        context: { asset_id: assetId, asset_name: assetName, missing_dimensions: missingDims },
        onAccept: async (proposedValue) => {
          const saved = await persistAcceptedAdvisory(principal, {
            kind: "dq_blind_spot_rules",
            entity_id: assetId,
            title: "Accepted Envoy DQ Rules",
            body: proposedValue,
          });
          const wfId = saved?.workflow_id || "";
          showToast(
            wfId
              ? `Submitted Envoy DQ rules for Owner approval (${wfId})`
              : `Saved accepted DQ rules for ${assetName} in Control Coverage`,
          );
          await refreshMainFragment();
          return { closeDrawer: true };
        },
      });
    }
  });

  document.addEventListener("submit", async (ev) => {
    const form = ev.target?.closest?.("[data-stewardship-form]");
    if (!form) return;
    const formKind = form.getAttribute("data-stewardship-form");
    const supported = new Set([
      "propose-term",
      "add-binding",
      "edit-term",
      "edit-accept-suggestion",
      "assign-orphan",
      "flag-metadata",
      "link-work-custom",
      "log-dq-incident",
    ]);
    if (!supported.has(formKind)) return;
    ev.preventDefault();
    const principal =
      form.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      new URLSearchParams(window.location.search).get("principal") ||
      "";
    const qs = `?principal=${encodeURIComponent(principal)}`;
    const fd = new FormData(form);
    const submitBtn = form.querySelector('button[type="submit"]');
    const origText = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Saving…";
    }

    const splitCsv = (raw) =>
      String(raw || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

    try {
      let resp;
      let toastMsg = "Saved";
      let reloadAfter = true;

      if (formKind === "add-binding") {
        const termId = form.getAttribute("data-term-id") || "";
        const mode = form.getAttribute("data-binding-mode") || "single";
        const payload = {
          binding_kind: String(fd.get("binding_kind") || "dataset_column"),
          target_asset_id: String(fd.get("target_asset_id") || "").trim(),
          target_field_or_metric: String(fd.get("target_field_or_metric") || "").trim(),
          mapping_notes: String(fd.get("mapping_notes") || "").trim(),
          is_authoritative_sor: fd.get("is_authoritative_sor") === "true",
        };
        if (mode === "composite") {
          const rows = Array.from(form.querySelectorAll("[data-binding-comp-row]"));
          const comps = rows
            .map((row) => ({
              slot_name: (row.querySelector("[data-comp-slot]")?.value || "").trim(),
              role: (row.querySelector("[data-comp-role]")?.value || "value").trim(),
              column_name: (row.querySelector("[data-comp-column]")?.value || "").trim(),
            }))
            .filter((c) => c.column_name.length > 0);
          if (comps.length < 2) {
            showToast("Composite multi-column mapping requires at least 2 physical columns.");
            return;
          }
          payload.binding_kind = "dataset_column";
          payload.column_components = comps;
          payload.target_field_or_metric = comps.map((c) => c.column_name).join(", ");
          const customExpr = String(fd.get("composition_expression") || "").trim();
          if (customExpr) payload.composition_expression = customExpr;
          toastMsg = `Composite ${comps.length}-column mapping linked`;
        } else {
          toastMsg = "Physical data mapping linked";
        }
        resp = await fetch(`/api/glossary/terms/${encodeURIComponent(termId)}/bindings${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
      } else if (formKind === "edit-term") {
        const termId = form.getAttribute("data-term-id") || "";
        const payload = {
          definition: String(fd.get("definition") || "").trim(),
          detailed_documentation: String(fd.get("detailed_documentation") || "").trim(),
          calculation_logic: String(fd.get("calculation_logic") || "").trim(),
          math_formula: String(fd.get("math_formula") || "").trim(),
          synonyms: splitCsv(fd.get("synonyms")),
          acronyms: splitCsv(fd.get("acronyms")),
          regulatory_citations: splitCsv(fd.get("regulatory_citations")),
          is_cde: fd.get("is_cde") === "true",
          change_summary: String(fd.get("change_summary") || "").trim() || null,
        };
        resp = await fetch(`/api/glossary/terms/${encodeURIComponent(termId)}${qs}`, {
          method: "PUT",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = "Glossary term updated and revision recorded";
      } else if (formKind === "edit-accept-suggestion") {
        const sugId = form.getAttribute("data-suggestion-id") || "";
        const payload = {
          decision: "accepted",
          edited_value: String(fd.get("edited_value") || "").trim(),
          review_note: String(fd.get("review_note") || "").trim() || null,
        };
        resp = await fetch(`/api/stewardship/suggestions/${encodeURIComponent(sugId)}/review${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = "Edited metadata suggestion accepted";
      } else if (formKind === "assign-orphan") {
        const assetId = form.getAttribute("data-asset-id") || "";
        const payload = {
          asset_id: assetId,
          steward_principal: String(fd.get("steward_principal") || "").trim() || null,
        };
        resp = await fetch(`/api/stewardship/orphans/assign${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = `Assigned steward to ${assetId}`;
      } else if (formKind === "flag-metadata") {
        const assetId = form.getAttribute("data-asset-id") || "";
        const payload = {
          asset_id: assetId,
          target_field: String(fd.get("target_field") || "description").trim(),
          issue_category: String(fd.get("issue_category") || "missing_definition").trim(),
          note: String(fd.get("note") || "").trim(),
        };
        resp = await fetch(`/api/stewardship/suggestions/flag${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = `Flagged ${payload.target_field} on ${assetId} for Steward review`;
        reloadAfter = false;
      } else if (formKind === "link-work-custom") {
        const incId = form.getAttribute("data-incident-id") || "";
        const payload = {
          provider: String(fd.get("provider") || "servicenow").trim(),
          project_key: String(fd.get("project_key") || "INC").trim(),
          assignee: String(fd.get("assignee") || "").trim(),
          existing_key: String(fd.get("existing_key") || "").trim() || null,
        };
        resp = await fetch(`/api/stewardship/dq-incidents/${encodeURIComponent(incId)}/work-link${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = `Linked ${payload.provider.toUpperCase()} work item to incident`;
      } else if (formKind === "log-dq-incident") {
        const domId = form.getAttribute("data-domain-id") || "";
        const createSnow = fd.get("create_servicenow_incident") === "true";
        const payload = {
          domain_id: domId && domId !== "all" ? domId : null,
          asset_id: String(fd.get("asset_id") || "").trim(),
          dq_dimension: String(fd.get("dq_dimension") || "Freshness").trim(),
          impact: String(fd.get("impact") || "2").trim(),
          urgency: String(fd.get("urgency") || "2").trim(),
          affected_column: String(fd.get("affected_column") || "").trim() || null,
          affected_scope: String(fd.get("affected_scope") || "").trim() || null,
          rule_code: String(fd.get("rule_code") || "").trim() || "dq_manual_alert",
          title: String(fd.get("title") || "").trim(),
          detail: String(fd.get("detail") || "").trim(),
          create_servicenow_incident: createSnow,
        };
        resp = await fetch(`/api/stewardship/dq-incidents${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = createSnow
          ? `Logged DQ incident "${payload.title}" & linked ServiceNow INC`
          : `Logged DQ incident "${payload.title}"`;
      } else {
        const payload = {
          name: String(fd.get("name") || "").trim(),
          scope: String(fd.get("scope") || "domain_scoped"),
          domain_id: String(fd.get("domain_id") || "ig").trim(),
          definition: String(fd.get("definition") || "").trim(),
          calculation_logic: String(fd.get("calculation_logic") || "").trim(),
          target_asset_id: String(fd.get("target_asset_id") || "").trim() || null,
          target_field_or_metric: String(fd.get("target_field_or_metric") || "").trim() || null,
        };
        resp = await fetch(`/api/glossary/terms${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify(payload),
        });
        toastMsg = `Proposed business term "${payload.name}" for review`;
      }

      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showToast(data.error || `Request failed (HTTP ${resp.status})`);
        return;
      }
      showToast(toastMsg);
      if (formKind === "flag-metadata") {
        form.reset();
        const detailsEl = form.closest("details");
        if (detailsEl) detailsEl.open = false;
      }
      if (reloadAfter) {
        await refreshMainFragment();
      }
    } catch (err) {
      showToast(`Stewardship save failed: ${err?.message || err}`);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  });

  // Waves 2-4 Governance Hub actions (Demand, Commitments, Q&A, Waivers, Collisions)
  document.addEventListener("click", async (ev) => {
    const btn = ev.target?.closest?.("[data-hub-action]");
    if (!btn) return;
    ev.preventDefault();
    const action = btn.getAttribute("data-hub-action");
    const principal =
      btn.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      "";
    const qs = `?principal=${encodeURIComponent(principal)}`;
    let url = "";
    let body = {};

    if (action === "endorse-demand") {
      const id = btn.getAttribute("data-demand-id");
      url = `/api/demand/${encodeURIComponent(id)}/endorse${qs}`;
    } else if (action === "prioritize-demand") {
      const id = btn.getAttribute("data-demand-id");
      const stage = btn.getAttribute("data-stage") || "prioritized_now";
      url = `/api/demand/${encodeURIComponent(id)}/prioritize${qs}`;
      body = { stage };
    } else if (action === "transition-commitment") {
      const id = btn.getAttribute("data-commitment-id");
      const status = btn.getAttribute("data-status") || "accepted";
      url = `/api/commitments/${encodeURIComponent(id)}/transition${qs}`;
      body = { status };
    } else if (action === "promote-question") {
      const id = btn.getAttribute("data-question-id");
      url = `/api/questions/${encodeURIComponent(id)}/answer${qs}`;
      body = { promote_to_glossary: true };
    } else if (action === "decide-waiver") {
      const id = btn.getAttribute("data-waiver-id");
      const decision = btn.getAttribute("data-decision") || "approved";
      url = `/api/compliance/waivers/${encodeURIComponent(id)}/decide${qs}`;
      body = { decision };
    } else if (action === "resolve-collision") {
      const id = btn.getAttribute("data-collision-id");
      url = `/api/glossary/collisions/${encodeURIComponent(id)}/resolve${qs}`;
    } else if (action === "print-compliance-report") {
      window.print();
      return;
    } else if (action === "promote-gap-demand") {
      url = `/api/search-gaps/promote${qs}`;
      body = {
        query: btn.getAttribute("data-gap-query") || "",
        domain_hint: btn.getAttribute("data-domain-hint") || "ig",
        mode: "create_demand",
      };
    } else if (action === "promote-gap-synonym") {
      url = `/api/search-gaps/promote${qs}`;
      body = {
        query: btn.getAttribute("data-gap-query") || "",
        domain_hint: btn.getAttribute("data-domain-hint") || "ig",
        mode: "add_synonym",
      };
    } else if (action === "confirm-attestation") {
      url = `/api/domains/attest-ownership${qs}`;
      body = {
        domain_id: btn.getAttribute("data-domain-id") || "ig",
        backup_deputy: btn.getAttribute("data-backup-deputy") || "",
        period_label: btn.getAttribute("data-period-label") || "2027-Q1",
        notes: "Confirmed domain ownership, deputy continuity, and CDE stewardship unchanged.",
      };
    } else {
      return;
    }

    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Working...";
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(body),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showToast(data.error || `Request failed (HTTP ${resp.status})`);
        btn.disabled = false;
        btn.textContent = origText;
        return;
      }
      if (action === "promote-gap-demand") {
        showToast(`Created demand item from search gap "${body.query}"`);
      } else if (action === "promote-gap-synonym") {
        showToast(`Added approved Search Lexicon synonym for "${body.query}"`);
      } else if (action === "promote-question") {
        showToast("Promoted accepted answer to Business Glossary");
      } else if (action === "transition-commitment") {
        showToast(`Commitment marked ${String(body.status || "updated").replace(/_/g, " ")}`);
      } else if (action === "confirm-attestation") {
        showToast(`Confirmed ownership continuity for ${body.period_label}`);
      } else if (action === "endorse-demand") {
        showToast("Endorsed demand request (+1)");
      } else {
        showToast("Governance update saved");
      }
      await refreshMainFragment();
    } catch (err) {
      showToast(`Governance action failed: ${err?.message || err}`);
      btn.disabled = false;
      btn.textContent = origText;
    }
  });

  document.addEventListener("submit", async (ev) => {
    const form = ev.target?.closest?.("[data-hub-form]");
    if (!form) return;
    ev.preventDefault();
    const kind = form.getAttribute("data-hub-form");
    const principal =
      form.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      "";
    const qs = `?principal=${encodeURIComponent(principal)}`;
    const fd = new FormData(form);
    let url = "";
    let payload = {};
    let toastMsg = "Saved";

    if (kind === "submit-demand") {
      url = `/api/demand${qs}`;
      const chipTags = fd
        .getAll("tagged_domain_chip")
        .map((s) => String(s).trim())
        .filter(Boolean);
      const csvTags = String(fd.get("tagged_domains") || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const tagged = Array.from(new Set([...chipTags, ...csvTags]));
      payload = {
        title: String(fd.get("title") || "").trim(),
        description: String(fd.get("description") || "").trim(),
        category: String(fd.get("category") || "cross_domain_feed"),
        priority_tier: String(fd.get("priority_tier") || "p1_high"),
        effort_tshirt: String(fd.get("effort_tshirt") || "m"),
        regulatory_driver: String(fd.get("priority_tier") || "") === "p0_regulatory",
        requesting_domain_id: String(fd.get("requesting_domain_id") || "ig").trim(),
        primary_domain_id: String(fd.get("primary_domain_id") || "ig").trim(),
        tagged_domains: tagged,
      };
      toastMsg = `Submitted demand "${payload.title}"`;
    } else if (kind === "update-demand-stage") {
      const demandId = form.getAttribute("data-demand-id") || "";
      url = `/api/demand/${encodeURIComponent(demandId)}/prioritize${qs}`;
      payload = { stage: String(fd.get("stage") || "triaged").trim() };
      toastMsg = `Updated demand stage to ${payload.stage.replace(/_/g, " ")}`;
    } else if (kind === "propose-commitment") {
      url = `/api/commitments${qs}`;
      payload = {
        committing_domain_id: String(fd.get("committing_domain_id") || "ig").trim(),
        requesting_domain_id: String(fd.get("requesting_domain_id") || "cg").trim(),
        owner_principal: String(fd.get("owner_principal") || "").trim() || null,
        due_date_iso: String(fd.get("due_date_iso") || "2027-01-31").trim(),
        deliverable: String(fd.get("deliverable") || "").trim(),
        demand_id: String(fd.get("demand_id") || "").trim() || null,
      };
      toastMsg = "Recorded cross-domain commitment";
    } else if (kind === "ask-question") {
      url = `/api/questions${qs}`;
      payload = {
        domain_id: String(fd.get("domain_id") || "ig").trim(),
        category: String(fd.get("category") || "business_definition"),
        question_text: String(fd.get("question_text") || "").trim(),
      };
      toastMsg = "Posted domain question";
    } else if (kind === "request-waiver") {
      url = `/api/compliance/waivers${qs}`;
      payload = {
        domain_id: String(fd.get("domain_id") || "ig").trim(),
        pillar: String(fd.get("pillar") || "metadata"),
        asset_id: String(fd.get("asset_id") || "").trim() || null,
        rule_summary: String(fd.get("rule_summary") || "").trim(),
        compensating_control: String(fd.get("compensating_control") || "").trim(),
        expires_on_iso: String(fd.get("expires_on_iso") || "2027-06-30").trim(),
      };
      toastMsg = "Submitted time-bound compliance waiver for Governor review";
    } else if (kind === "attest-ownership") {
      url = `/api/domains/attest-ownership${qs}`;
      payload = {
        domain_id: String(fd.get("domain_id") || "ig").trim(),
        backup_deputy: String(fd.get("backup_deputy") || "").trim(),
        period_label: String(fd.get("period_label") || "2026-Q4").trim(),
        notes: String(fd.get("notes") || "").trim(),
      };
      toastMsg = "Recorded domain ownership attestation";
    } else {
      return;
    }

    const submitBtn = form.querySelector('button[type="submit"]');
    const origText = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Saving…";
    }
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showToast(data.error || `Failed to submit (HTTP ${resp.status})`);
        return;
      }
      showToast(toastMsg);
      await refreshMainFragment();
    } catch (err) {
      showToast(`Submission failed: ${err?.message || err}`);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  });

  // Stack Overflow-style Domain Q&A actions (upvote, accept answer, insert @role mention)
  document.addEventListener("click", async (ev) => {
    const insertBtn = ev.target?.closest?.("[data-mention-insert]");
    if (insertBtn) {
      ev.preventDefault();
      const token = insertBtn.getAttribute("data-mention-insert") || "";
      const targetId = insertBtn.getAttribute("data-mention-target") || "";
      const target = targetId ? document.getElementById(targetId) : null;
      if (target && token) {
        const prefix = target.value && !/\s$/.test(target.value) ? " " : "";
        target.value = `${target.value}${prefix}${token} `;
        target.focus();
      }
      return;
    }

    const qaBtn = ev.target?.closest?.("[data-qa-action]");
    if (!qaBtn) return;
    ev.preventDefault();
    const action = qaBtn.getAttribute("data-qa-action");
    const principal =
      qaBtn.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      "";
    const qs = `?principal=${encodeURIComponent(principal)}`;
    const qid = qaBtn.getAttribute("data-question-id") || "";
    const aid = qaBtn.getAttribute("data-answer-id") || "";
    let url = "";

    if (action === "upvote-question") {
      url = `/api/questions/${encodeURIComponent(qid)}/upvote${qs}`;
    } else if (action === "upvote-answer") {
      url = `/api/questions/${encodeURIComponent(qid)}/answers/${encodeURIComponent(aid)}/upvote${qs}`;
    } else if (action === "accept-answer") {
      url = `/api/questions/${encodeURIComponent(qid)}/answers/${encodeURIComponent(aid)}/accept${qs}`;
    } else {
      return;
    }

    const origText = qaBtn.textContent;
    qaBtn.disabled = true;
    qaBtn.textContent = "...";
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: "{}",
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        showToast(err.error || `Q&A action failed (HTTP ${resp.status})`);
        qaBtn.disabled = false;
        qaBtn.textContent = origText;
        return;
      }
      showToast(action === "accept-answer" ? "Marked answer as accepted" : "Vote recorded");
      await refreshMainFragment();
    } catch (err) {
      showToast(`Q&A action failed: ${err?.message || err}`);
      qaBtn.disabled = false;
      qaBtn.textContent = origText;
    }
  });

  document.addEventListener("submit", async (ev) => {
    const form = ev.target?.closest?.("[data-qa-form]");
    if (!form) return;
    ev.preventDefault();
    const kind = form.getAttribute("data-qa-form");
    const principal =
      form.getAttribute("data-principal") ||
      getActivePrincipal(config) ||
      "";
    const qs = `?principal=${encodeURIComponent(principal)}`;
    const fd = new FormData(form);
    let url = "";
    let payload = {};

    if (kind === "ask-question") {
      const tags = String(fd.get("tags") || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      url = `/api/questions${qs}`;
      payload = {
        title: String(fd.get("title") || "").trim(),
        domain_id: String(fd.get("domain_id") || "ig").trim(),
        category: String(fd.get("category") || "business_definition"),
        question_text: String(fd.get("question_text") || "").trim(),
        tags,
      };
    } else if (kind === "post-answer") {
      const qid = form.getAttribute("data-question-id") || "";
      url = `/api/questions/${encodeURIComponent(qid)}/answers${qs}`;
      payload = {
        answer_text: String(fd.get("answer_text") || "").trim(),
      };
    } else {
      return;
    }

    const resp = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      showToast(err.error || `Failed to submit (HTTP ${resp.status})`);
      return;
    }
    showToast(kind === "ask-question" ? "Question posted to Domain Q&A" : "Answer posted");
    await refreshMainFragment();
  });

  // Quick-Peek trigger delegation for Pure-Roc SSR pages (e.g. /search hit cards)
  document.addEventListener("click", (ev) => {
    const qpBtn = ev.target?.closest?.("[data-search-quick-peek]");
    if (!qpBtn) return;
    ev.preventDefault();
    document.dispatchEvent(
      new CustomEvent("portico.cmd.v1.quick_peek", {
        bubbles: true,
        detail: {
          id: qpBtn.getAttribute("data-qp-id") || "",
          entity_type: qpBtn.getAttribute("data-qp-type") || "",
          title: qpBtn.getAttribute("data-qp-title") || "",
          summary: qpBtn.getAttribute("data-qp-summary") || "",
          classification: qpBtn.getAttribute("data-qp-class") || "",
          route: qpBtn.getAttribute("data-qp-route") || "",
          rrf_score: qpBtn.getAttribute("data-qp-rrf") || "",
        },
      }),
    );
  });

  // Search Lexicon Governance Console (/search/lexicon)
  document.addEventListener("submit", async (ev) => {
    const form = ev.target?.closest?.("[data-lexicon-create-form]");
    if (!form) return;
    ev.preventDefault();
    const postUrl = form.getAttribute("data-post-url") || "/api/search/lexicon";
    const fd = new FormData(form);
    const payload = {
      entry_kind: String(fd.get("entry_kind") || "synonym_ring").trim(),
      domain_id: String(fd.get("domain_id") || "").trim() || null,
      primary_input: String(fd.get("primary_input") || "").trim(),
      secondary_input: String(fd.get("secondary_input") || "").trim(),
    };
    const resp = await fetch(postUrl, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      showToast(err.error || `Lexicon save failed (HTTP ${resp.status})`);
      return;
    }
    showToast("Search lexicon entry saved");
    await refreshMainFragment();
  });

  document.addEventListener("click", async (ev) => {
    const btn = ev.target?.closest?.("[data-lexicon-action]");
    if (!btn) return;
    ev.preventDefault();
    const url = btn.getAttribute("data-url") || "";
    if (!url) return;
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "...";
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: "{}",
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        showToast(err.error || `Lexicon update failed (HTTP ${resp.status})`);
        btn.disabled = false;
        btn.textContent = origText;
        return;
      }
      showToast("Search lexicon updated");
      await refreshMainFragment();
    } catch (err) {
      showToast(`Lexicon update failed: ${err?.message || err}`);
      btn.disabled = false;
      btn.textContent = origText;
    }
  });
}

function wireQaPrePostDeflection(config) {
  if (window.__porticoQaDeflectionWired) return;
  window.__porticoQaDeflectionWired = true;
  let timer = null;

  document.addEventListener("input", (ev) => {
    const input = ev.target?.closest?.("[data-qa-deflect-input]");
    if (!input) return;
    const form = input.closest("form");
    const box = form?.querySelector?.("[data-qa-deflect-box]");
    if (!box) return;
    const q = String(input.value || "").trim();
    if (timer) window.clearTimeout(timer);
    if (q.length < 3) {
      box.style.display = "none";
      box.innerHTML = "";
      return;
    }
    const principal = input.getAttribute("data-principal") || getActivePrincipal(config) || "";
    timer = window.setTimeout(async () => {
      try {
        const resp = await fetch(
          `/api/search?q=${encodeURIComponent(q)}&principal=${encodeURIComponent(principal)}&limit=6`,
          { headers: { accept: "application/json" } },
        );
        if (!resp.ok) return;
        const data = await resp.json().catch(() => ({}));
        const rawHits = Array.isArray(data?.hits) ? data.hits : Array.isArray(data?.results) ? data.results : [];
        const matches = rawHits
          .filter((h) => {
            const k = String(h?.entity_type || h?.content_type || "").toLowerCase();
            return k.includes("glossary") || k.includes("question") || k.includes("qa") || k.includes("metric");
          })
          .slice(0, 4);
        if (matches.length === 0) {
          box.style.display = "none";
          box.innerHTML = "";
          return;
        }
        const itemsHtml = matches
          .map((m) => {
            const href = escapeHtml(buildPortalHref(m.route || m.href || "/glossary", config));
            const title = escapeHtml(m.title || m.name || m.id || "Governed entry");
            const kind = escapeHtml(String(m.entity_type || m.content_type || "match").replace(/_/g, " "));
            const snippet = escapeHtml(String(m.summary || m.snippet || "").slice(0, 120));
            return `<li style="margin:4px 0;"><a href="${href}" style="font-weight:600;">${title}</a> <span class="pill" style="font-size:10px;">${kind}</span><div class="text-muted" style="font-size:11.5px;">${snippet}</div></li>`;
          })
          .join("");
        box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;"><strong style="font-size:12px;">Existing Governed Answers &amp; Glossary Terms (${matches.length})</strong><button type="button" class="btn btn-sm" data-qa-deflect-dismiss="true">This answered my question</button></div><ul style="margin:0;padding-left:18px;">${itemsHtml}</ul>`;
        box.style.display = "block";
      } catch {
        // Silent deflection failure — user can still post normally.
      }
    }, 260);
  });

  document.addEventListener("click", (ev) => {
    const dismiss = ev.target?.closest?.("[data-qa-deflect-dismiss]");
    if (!dismiss) return;
    ev.preventDefault();
    const details = dismiss.closest("details");
    const form = dismiss.closest("form");
    const box = form?.querySelector?.("[data-qa-deflect-box]");
    if (box) {
      box.style.display = "none";
      box.innerHTML = "";
    }
    if (form) form.reset();
    if (details) details.open = false;
    showToast("Question deflected by existing governed knowledge");
  });
}

function wireMetadataReviewKeyboardShortcuts() {
  if (window.__porticoMetadataKbWired) return;
  window.__porticoMetadataKbWired = true;
  let activeIdx = -1;

  const pendingCards = () =>
    Array.from(
      document.querySelectorAll(
        '[data-metadata-review-roc-ssr="true"] [data-suggestion-card][data-suggestion-pending="true"]',
      ),
    );

  const focusCardAt = (nextIdx) => {
    const cards = pendingCards();
    if (cards.length === 0) return null;
    cards.forEach((c) => c.classList.remove("portico-kb-focused"));
    activeIdx = ((nextIdx % cards.length) + cards.length) % cards.length;
    const card = cards[activeIdx];
    card.classList.add("portico-kb-focused");
    card.scrollIntoView({ behavior: "smooth", block: "center" });
    return card;
  };

  document.addEventListener("portico:morphed", () => {
    activeIdx = -1;
  });

  document.addEventListener("keydown", (ev) => {
    if (!document.querySelector('[data-metadata-review-roc-ssr="true"]')) return;
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    const tag = String(ev.target?.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || ev.target?.isContentEditable) {
      return;
    }
    const key = String(ev.key || "").toLowerCase();
    if (key === "j") {
      ev.preventDefault();
      focusCardAt(activeIdx + 1);
    } else if (key === "k") {
      ev.preventDefault();
      focusCardAt(activeIdx <= 0 ? pendingCards().length - 1 : activeIdx - 1);
    } else if (key === "a" || key === "r" || key === "e") {
      const cards = pendingCards();
      const card = (activeIdx >= 0 && cards[activeIdx]) || focusCardAt(0);
      if (!card) return;
      ev.preventDefault();
      if (key === "a") {
        card.querySelector('[data-stewardship-action="review-suggestion"][data-decision="accepted"]')?.click();
      } else if (key === "r") {
        card.querySelector('[data-stewardship-action="review-suggestion"][data-decision="rejected"]')?.click();
      } else if (key === "e") {
        const disc = card.querySelector("[data-edit-accept-disclosure]");
        if (disc) {
          disc.open = true;
          disc.querySelector('textarea[name="edited_value"]')?.focus();
        }
      }
    }
  });
}

function wireContextualRequestAccessModal(config) {
  if (window.__porticoRequestAccessModalWired) return;
  window.__porticoRequestAccessModalWired = true;

  const ensureDialog = () => {
    let dlg = document.getElementById("portico-contextual-access-dialog");
    if (dlg) return dlg;
    dlg = document.createElement("dialog");
    dlg.id = "portico-contextual-access-dialog";
    dlg.className = "portico-access-modal";
    dlg.innerHTML = `
      <form method="dialog" class="portico-access-modal-form" data-contextual-access-form="true">
        <div class="portico-access-modal-head">
          <div>
            <div class="text-muted mono" style="font-size:10.5px;text-transform:uppercase;">Governed Access Workflow</div>
            <h2 style="margin:2px 0 0;font-size:16px;" data-ca-heading="true">Request Dataset Access</h2>
          </div>
          <button type="button" class="btn btn-sm" data-ca-close="true" aria-label="Close">✕</button>
        </div>
        <div class="portico-access-modal-body">
          <div class="portico-access-context-grid">
            <div><span class="text-muted" style="font-size:11px;">Target Asset</span><div class="mono" style="font-weight:600;font-size:12.5px;" data-ca-asset-label="true"></div></div>
            <div data-ca-column-wrap="true" style="display:none;"><span class="text-muted" style="font-size:11px;">Column / Field</span><div class="mono" style="font-weight:600;font-size:12.5px;" data-ca-column-label="true"></div></div>
            <div data-ca-term-wrap="true" style="display:none;"><span class="text-muted" style="font-size:11px;">Glossary Term</span><div style="font-weight:600;font-size:12.5px;" data-ca-term-label="true"></div></div>
          </div>
          <input type="hidden" name="dataset" value="" />
          <input type="hidden" name="column_name" value="" />
          <input type="hidden" name="glossary_term" value="" />
          <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
            <span class="text-muted">Data Classification Tier</span>
            <select name="classification" class="portico-wf-control" data-ca-classification="true">
              <option value="CONFIDENTIAL">CONFIDENTIAL (Parallel Data Owner + Data Steward SoD)</option>
              <option value="INTERNAL">INTERNAL (Data Steward Approval)</option>
            </select>
          </label>
          <div class="portico-access-approver-preview" data-ca-approver-preview="true"></div>
          <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
            <span class="text-muted">Business Justification</span>
            <textarea name="justification" class="portico-wf-control" rows="3" required minlength="5" placeholder="Describe your analytical or reporting use case, required columns, and duration..."></textarea>
          </label>
          <div class="text-muted" style="font-size:11.5px;" data-ca-status="true"></div>
        </div>
        <div class="portico-access-modal-foot">
          <button type="button" class="btn btn-sm" data-ca-close="true">Cancel</button>
          <button type="submit" class="btn btn-sm btn-primary" data-ca-submit="true">Submit Access Request</button>
        </div>
      </form>
    `;
    document.body.appendChild(dlg);

    const updatePreview = () => {
      const cls = String(dlg.querySelector("[data-ca-classification]")?.value || "CONFIDENTIAL").toUpperCase();
      const preview = dlg.querySelector("[data-ca-approver-preview]");
      if (!preview) return;
      if (cls === "CONFIDENTIAL") {
        preview.innerHTML = `<strong>Approval Route:</strong> Parallel <strong>Data Owner</strong> + <strong>Data Steward</strong> SoD sign-off → Consumer CLS/RLS attestation · <strong>24h SLA</strong> (auto-escalates to Enterprise Governor).`;
      } else {
        preview.innerHTML = `<strong>Approval Route:</strong> <strong>Data Steward</strong> review → Consumer attestation · <strong>24h SLA</strong>.`;
      }
    };
    dlg.querySelector("[data-ca-classification]")?.addEventListener("change", updatePreview);
    dlg.querySelectorAll("[data-ca-close]").forEach((b) =>
      b.addEventListener("click", () => dlg.close()),
    );
    dlg.addEventListener("click", (ev) => {
      if (ev.target === dlg) dlg.close();
    });

    const form = dlg.querySelector("[data-contextual-access-form]");
    form?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(form);
      const dataset = String(fd.get("dataset") || "").trim();
      const col = String(fd.get("column_name") || "").trim();
      const term = String(fd.get("glossary_term") || "").trim();
      const classification = String(fd.get("classification") || "CONFIDENTIAL").trim().toUpperCase();
      const rawJust = String(fd.get("justification") || "").trim();
      if (rawJust.length < 5) {
        showToast("Please provide a brief business justification (min 5 characters).");
        return;
      }
      const contextBits = [];
      if (col) contextBits.push(`column: ${col}`);
      if (term) contextBits.push(`glossary term: ${term}`);
      const justification = contextBits.length > 0
        ? `${rawJust} (${contextBits.join(", ")})`
        : rawJust;
      const principal = getActivePrincipal(config) || "";
      const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
      const submitBtn = dlg.querySelector("[data-ca-submit]");
      const statusEl = dlg.querySelector("[data-ca-status]");
      const origLabel = submitBtn?.textContent || "Submit Access Request";
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Submitting…";
      }
      try {
        const resp = await fetch(`/api/workflows/instances${qs}`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({
            def_id: "dataset_access_approval",
            values: { dataset, classification, justification },
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || data.ok === false) {
          const errMsg = data.error || `Request failed (HTTP ${resp.status})`;
          if (statusEl) statusEl.textContent = errMsg;
          showToast(errMsg);
          return;
        }
        const wfId = data?.instance?.instance_id || data?.instance_id || "";
        dlg.close();
        showToast(
          wfId
            ? `Access request submitted (${wfId}) — approvers notified`
            : `Access request submitted for ${dataset}`,
        );
      } catch (err) {
        const msg = `Access request failed: ${err?.message || err}`;
        if (statusEl) statusEl.textContent = msg;
        showToast(msg);
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = origLabel;
        }
      }
    });

    dlg._updatePreview = updatePreview;
    return dlg;
  };

  document.addEventListener("click", (ev) => {
    const trigger = ev.target?.closest?.("[data-request-access], [data-request-access-column]");
    if (!trigger) return;
    ev.preventDefault();
    const dlg = ensureDialog();
    const pathMatch = window.location.pathname.match(/^\/catalog\/([^/?#]+)/);
    const pageAssetId =
      document.querySelector("[data-catalog-edit-form]")?.getAttribute("data-asset-id") ||
      (pathMatch ? decodeURIComponent(pathMatch[1]) : "");
    const dataset =
      trigger.getAttribute("data-request-access") ||
      trigger.getAttribute("data-asset-id") ||
      pageAssetId ||
      "";
    if (!dataset) return;
    const assetName = trigger.getAttribute("data-asset-name") || dataset;
    const col = trigger.getAttribute("data-request-access-column") || trigger.getAttribute("data-column") || "";
    const term = trigger.getAttribute("data-glossary-term") || "";
    const rawCls = String(trigger.getAttribute("data-classification") || "CONFIDENTIAL").toUpperCase();
    const cls = rawCls === "INTERNAL" || rawCls === "PUBLIC" ? "INTERNAL" : "CONFIDENTIAL";

    const form = dlg.querySelector("[data-contextual-access-form]");
    form?.reset();
    form.querySelector('input[name="dataset"]').value = dataset;
    form.querySelector('input[name="column_name"]').value = col;
    form.querySelector('input[name="glossary_term"]').value = term;
    const clsSel = dlg.querySelector("[data-ca-classification]");
    if (clsSel) clsSel.value = cls;

    dlg.querySelector("[data-ca-heading]").textContent = col
      ? `Request Column Access · ${col}`
      : `Request Access · ${assetName}`;
    dlg.querySelector("[data-ca-asset-label]").textContent = assetName === dataset ? dataset : `${assetName} (${dataset})`;

    const colWrap = dlg.querySelector("[data-ca-column-wrap]");
    if (colWrap) {
      colWrap.style.display = col ? "" : "none";
      dlg.querySelector("[data-ca-column-label]").textContent = col;
    }
    const termWrap = dlg.querySelector("[data-ca-term-wrap]");
    if (termWrap) {
      termWrap.style.display = term ? "" : "none";
      dlg.querySelector("[data-ca-term-label]").textContent = term;
    }
    const justArea = form.querySelector('textarea[name="justification"]');
    if (justArea) {
      justArea.value = col
        ? `Requesting governed access to column '${col}' on ${dataset}${term ? ` (${term})` : ""} for operational analytics.`
        : `Requesting governed access to ${assetName} (${dataset}) for analytical reporting.`;
    }
    const statusEl = dlg.querySelector("[data-ca-status]");
    if (statusEl) statusEl.textContent = "";
    dlg._updatePreview?.();
    if (typeof dlg.showModal === "function") {
      dlg.showModal();
    } else {
      dlg.setAttribute("open", "open");
    }
    justArea?.focus();
  });
}

function wireMarketplacePublishPreflight(config) {
  if (window.__porticoMpPreflightWired) return;
  window.__porticoMpPreflightWired = true;

  // Auto-open the guided Publish Data Product wizard when linked via /marketplace?open=publish
  const openParam = new URLSearchParams(window.location.search).get("open");
  if (openParam === "publish") {
    const panel = document.getElementById("mp-publish-panel");
    if (panel) {
      panel.hidden = false;
      panel.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  document.addEventListener("click", async (ev) => {
    const btn = ev.target?.closest?.("[data-mp-preflight]");
    if (!btn) return;
    ev.preventDefault();
    const form = document.getElementById("mp-publish-form");
    const panel = document.querySelector("[data-mp-preflight-panel]");
    if (!form || !panel) return;
    const fd = new FormData(form);
    const checkedBoxes = Array.from(
      form.querySelectorAll('input[name="output_contract_ids"]:checked'),
    );
    const outputIds = Array.from(
      new Set(
        checkedBoxes
          .map((el) => (el.value || el.getAttribute("data-mp-asset-id") || "").trim())
          .filter(Boolean),
      ),
    );
    const principal = getActivePrincipal(config) || "";
    const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Running Pre-Flight…";
    try {
      const resp = await fetch(`/api/marketplace/publish/preflight${qs}`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({
          name: String(fd.get("name") || "").trim(),
          domain: String(fd.get("domain") || "").trim(),
          purpose: String(fd.get("purpose") || "").trim(),
          output_contract_ids: outputIds,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || data.ok === false) {
        showToast(data.error || `Pre-flight check failed (HTTP ${resp.status})`);
        return;
      }
      const checks = Array.isArray(data.checks) ? data.checks : [];
      const verdictPill = data.ready ? "pill-healthy" : "pill-warn";
      const cardsHtml = checks
        .map((c) => {
          const stCls =
            c.status === "pass" ? "pill-healthy" : c.status === "fail" ? "pill-danger" : "pill-warn";
          return `<div class="portico-card" style="padding:8px 10px;"><div class="w-row" style="gap:6px;align-items:center;"><strong style="font-size:12px;">${escapeHtml(c.pillar)}</strong><span class="pill ${stCls} mono">${escapeHtml(String(c.score_pct))}%</span></div><div class="text-muted" style="font-size:11.5px;margin-top:4px;">${escapeHtml(c.detail)}</div></div>`;
        })
        .join("");
      const missingAssets = Array.isArray(data.missing_metadata_assets) ? data.missing_metadata_assets : [];
      const dqRecs = Array.isArray(data.recommended_dq_rules) ? data.recommended_dq_rules : [];
      const enrichBtn =
        missingAssets.length > 0
          ? `<button type="button" class="btn btn-sm" data-stewardship-action="ai-draft" data-asset-id="${escapeHtml(missingAssets[0])}" data-principal="${escapeHtml(principal)}">Queue Envoy Metadata Drafts</button>`
          : "";
      const dqList =
        dqRecs.length > 0
          ? `<div class="text-muted" style="font-size:11.5px;margin-top:6px;"><strong>Baseline ODCS Recommendations:</strong> ${escapeHtml(dqRecs.join(" · "))}</div>`
          : "";
      panel.innerHTML = `
        <div class="w-row" style="gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px;">
          <strong style="font-size:13px;">Envoy 4-Pillar Governance Pre-Flight</strong>
          <div class="w-inline" style="gap:6px;flex-wrap:wrap;">
            <span class="pill ${verdictPill} mono">${escapeHtml(data.verdict || "")}</span>
            ${enrichBtn}
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;">${cardsHtml}</div>
        ${dqList}
      `;
      panel.hidden = false;
      showToast(data.verdict || "Governance pre-flight complete");
    } catch (err) {
      showToast(`Pre-flight failed: ${err?.message || err}`);
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  });
}

function wireDemandBoardViewToggle() {
  if (window.__porticoDemandViewToggleWired) return;
  window.__porticoDemandViewToggleWired = true;

  const applyView = (mode) => {
    const chosen = mode === "board" ? "board" : "table";
    document.querySelectorAll("[data-demand-view]").forEach((el) => {
      el.hidden = el.getAttribute("data-demand-view") !== chosen;
    });
    document.querySelectorAll("[data-demand-view-toggle]").forEach((btn) => {
      const active = btn.getAttribute("data-demand-view-toggle") === chosen;
      btn.classList.toggle("btn-primary", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  };

  const restore = () => {
    try {
      const saved = window.sessionStorage?.getItem("portico-demand-view");
      if (saved === "board" || saved === "table") applyView(saved);
    } catch {
      // ignore storage errors
    }
  };
  restore();
  document.addEventListener("portico:morphed", restore);

  document.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-demand-view-toggle]");
    if (!btn) return;
    ev.preventDefault();
    const mode = btn.getAttribute("data-demand-view-toggle") || "table";
    try {
      window.sessionStorage?.setItem("portico-demand-view", mode);
    } catch {
      // ignore storage errors
    }
    applyView(mode);
  });
}

function wireHomeQuickApproveDrawer(config) {
  if (window.__porticoQuickApproveWired) return;
  window.__porticoQuickApproveWired = true;

  const openDrawer = async () => {
    let dlg = document.getElementById("portico-quick-approve-dialog");
    if (!dlg) {
      dlg = document.createElement("dialog");
      dlg.id = "portico-quick-approve-dialog";
      dlg.className = "portico-access-modal";
      dlg.setAttribute("aria-label", "Quick-Approve Governance Inbox");
      document.body.appendChild(dlg);
      dlg.addEventListener("click", (e) => {
        if (e.target === dlg) dlg.close();
      });
    }

    const principal = getActivePrincipal(config) || "";
    const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";

    const render = async () => {
      dlg.innerHTML = `<div class="portico-access-modal-body"><div class="w-row" style="align-items:center;"><h3 style="margin:0;font-size:15px;">Quick-Approve Inbox</h3><button type="button" class="btn btn-sm" data-qa-close>Close</button></div><div class="text-muted" style="font-size:12px;">Loading open approvals &amp; pending waivers…</div></div>`;
      dlg.querySelector("[data-qa-close]")?.addEventListener("click", () => dlg.close());
      if (!dlg.open) dlg.showModal();

      try {
        const res = await fetch(`/api/home/quick-approvals${qs}`, { cache: "no-store" });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || data.ok === false) {
          dlg.innerHTML = `<div class="portico-access-modal-body"><div class="w-row" style="align-items:center;"><h3 style="margin:0;font-size:15px;">Quick-Approve Inbox</h3><button type="button" class="btn btn-sm" data-qa-close>Close</button></div><div class="text-muted" style="font-size:12px;">${escapeHtml(data.error || "Unable to load quick-approve items.")}</div></div>`;
          dlg.querySelector("[data-qa-close]")?.addEventListener("click", () => dlg.close());
          return;
        }

        const tasks = Array.isArray(data.workflow_tasks) ? data.workflow_tasks : [];
        const waivers = Array.isArray(data.pending_waivers) ? data.pending_waivers : [];
        const metaCount = Number(data.pending_metadata_count || 0);
        const formReqCount = Number(data.form_required_task_count || 0);
        const ro = Boolean(data.read_only);

        const tasksHtml =
          tasks.length === 0
            ? `<div class="text-muted" style="font-size:12px;padding:6px 0;">No 1-click inline workflow approvals pending.</div>`
            : tasks
                .map(
                  (t) => `<div class="portico-card" style="padding:8px 10px;display:flex;flex-direction:column;gap:5px;">
                    <div class="w-row" style="gap:6px;align-items:center;flex-wrap:wrap;">
                      <span class="pill pill-primary mono" style="font-size:10px;">${escapeHtml(t.def_id)}</span>
                      <strong style="font-size:12.5px;">${escapeHtml(t.title)}</strong>
                      <span class="pill mono" style="font-size:10px;">${escapeHtml(t.assignee_role)}</span>
                    </div>
                    ${t.detail ? `<div style="font-size:12px;"><strong>Target:</strong> <span class="mono">${escapeHtml(t.detail)}</span></div>` : ""}
                    ${t.justification ? `<div class="text-muted" style="font-size:11.5px;">${escapeHtml(t.justification)}</div>` : ""}
                    <div class="w-inline" style="gap:6px;margin-top:2px;flex-wrap:wrap;">
                      ${
                        ro
                          ? `<span class="pill">Read-Only</span>`
                          : `<button type="button" class="btn btn-sm btn-primary" data-qa-task-id="${escapeHtml(t.task_id)}" data-qa-outcome="approve">Approve ✓</button>
                             <button type="button" class="btn btn-sm" data-qa-task-id="${escapeHtml(t.task_id)}" data-qa-outcome="reject">Reject</button>`
                      }
                      <a class="btn btn-sm" href="${escapeHtml(t.href)}">Open Workflow →</a>
                    </div>
                  </div>`,
                )
                .join("");

        const waiversHtml =
          waivers.length === 0
            ? `<div class="text-muted" style="font-size:12px;padding:6px 0;">No inline compliance waivers awaiting your approval.</div>`
            : waivers
                .map(
                  (w) => `<div class="portico-card" style="padding:8px 10px;display:flex;flex-direction:column;gap:5px;">
                    <div class="w-row" style="gap:6px;align-items:center;flex-wrap:wrap;">
                      <span class="pill pill-warn mono" style="font-size:10px;">${escapeHtml(w.domain_id)} · ${escapeHtml(w.pillar)}</span>
                      <strong style="font-size:12.5px;">${escapeHtml(w.rule_summary)}</strong>
                      <span class="pill mono" style="font-size:10px;">Expires ${escapeHtml(w.expires_on_iso)}</span>
                    </div>
                    <div class="text-muted" style="font-size:11.5px;">Control: ${escapeHtml(w.compensating_control)}</div>
                    <div class="w-inline" style="gap:6px;margin-top:2px;flex-wrap:wrap;">
                      <button type="button" class="btn btn-sm btn-primary" data-qa-waiver-id="${escapeHtml(w.waiver_id)}" data-qa-decision="approved">Approve Waiver ✓</button>
                      <button type="button" class="btn btn-sm" data-qa-waiver-id="${escapeHtml(w.waiver_id)}" data-qa-decision="rejected">Reject</button>
                    </div>
                  </div>`,
                )
                .join("");

        const formReqBanner =
          formReqCount > 0
            ? `<div class="portico-card" style="padding:8px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                 <span class="text-muted" style="font-size:12px;"><strong>${escapeHtml(String(formReqCount))}</strong> other open workflow task(s) require additional form inputs and must be reviewed in Workflows.</span>
                 <a class="btn btn-sm" href="/workflows${qs}">Open Workflows →</a>
               </div>`
            : "";

        const metaBanner =
          metaCount > 0
            ? `<div class="portico-card" style="padding:8px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                 <span style="font-size:12px;"><strong>${escapeHtml(String(metaCount))}</strong> metadata review suggestion(s) awaiting stewardship triage.</span>
                 <a class="btn btn-sm" href="/metadata-review${qs}">Open Metadata Queue →</a>
               </div>`
            : "";

        dlg.innerHTML = `<div class="portico-access-modal-body" style="max-height:80vh;overflow-y:auto;">
          <div class="w-row" style="align-items:center;gap:8px;">
            <div>
              <h3 style="margin:0;font-size:15px;">Quick-Approve Governance Inbox</h3>
              <div class="text-muted" style="font-size:11.5px;">Showing only 1-click inline approvals that require no additional form inputs.</div>
            </div>
            <button type="button" class="btn btn-sm" data-qa-close>Close</button>
          </div>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <div class="w-row" style="align-items:center;"><strong style="font-size:12px;text-transform:uppercase;letter-spacing:0.04em;color:var(--fg-muted);">Inline Workflow Approvals (${tasks.length})</strong></div>
            ${tasksHtml}
          </div>
          ${
            waivers.length > 0
              ? `<div style="display:flex;flex-direction:column;gap:8px;margin-top:4px;">
                   <div class="w-row" style="align-items:center;"><strong style="font-size:12px;text-transform:uppercase;letter-spacing:0.04em;color:var(--fg-muted);">Pending Compliance Waivers (${waivers.length})</strong></div>
                   ${waiversHtml}
                 </div>`
              : ""
          }
          ${formReqBanner}
          ${metaBanner}
        </div>`;

        dlg.querySelector("[data-qa-close]")?.addEventListener("click", () => dlg.close());

        dlg.querySelectorAll("[data-qa-task-id]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const taskId = btn.getAttribute("data-qa-task-id");
            const outcome = btn.getAttribute("data-qa-outcome") || "approve";
            btn.disabled = true;
            btn.textContent = "Saving…";
            try {
              const r = await fetch(`/api/workflows/tasks/${encodeURIComponent(taskId)}/submit${qs}`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ outcome, values: {} }),
              });
              const d = await r.json().catch(() => ({}));
              if (!r.ok || d.ok === false) {
                showToast(d.error || d.reason || "Workflow decision failed");
                btn.disabled = false;
                btn.textContent = outcome === "approve" ? "Approve ✓" : "Reject";
                return;
              }
              showToast(`Workflow task ${outcome === "approve" ? "approved" : "rejected"}`);
              await render();
              await refreshMainFragment();
            } catch (err) {
              showToast(`Decision failed: ${err?.message || err}`);
              btn.disabled = false;
            }
          });
        });

        dlg.querySelectorAll("[data-qa-waiver-id]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const wid = btn.getAttribute("data-qa-waiver-id");
            const decision = btn.getAttribute("data-qa-decision") || "approved";
            btn.disabled = true;
            btn.textContent = "Saving…";
            try {
              const r = await fetch(`/api/compliance/waivers/${encodeURIComponent(wid)}/decide${qs}`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ decision }),
              });
              const d = await r.json().catch(() => ({}));
              if (!r.ok || d.ok === false) {
                showToast(d.error || "Waiver decision failed");
                btn.disabled = false;
                return;
              }
              showToast(`Compliance waiver ${decision}`);
              await render();
              await refreshMainFragment();
            } catch (err) {
              showToast(`Waiver decision failed: ${err?.message || err}`);
              btn.disabled = false;
            }
          });
        });
      } catch (err) {
        dlg.innerHTML = `<div class="portico-access-modal-body"><div class="w-row"><h3 style="margin:0;font-size:15px;">Quick-Approve Inbox</h3><button type="button" class="btn btn-sm" data-qa-close>Close</button></div><div class="text-muted">${escapeHtml(err?.message || "Load failed")}</div></div>`;
        dlg.querySelector("[data-qa-close]")?.addEventListener("click", () => dlg.close());
      }
    };

    await render();
  };

  document.addEventListener("click", (ev) => {
    const trigger = ev.target?.closest?.('a[href="#quick-approve"], [data-open-quick-approve]');
    if (!trigger) return;
    ev.preventDefault();
    openDrawer();
  });
}

function wireWeeklyDigestModal(config) {
  if (window.__porticoWeeklyDigestWired) return;
  window.__porticoWeeklyDigestWired = true;

  const openDigest = async (domainHint) => {
    let dlg = document.getElementById("portico-weekly-digest-dialog");
    if (!dlg) {
      dlg = document.createElement("dialog");
      dlg.id = "portico-weekly-digest-dialog";
      dlg.className = "portico-access-modal";
      dlg.setAttribute("aria-label", "Weekly Domain Health Digest");
      document.body.appendChild(dlg);
      dlg.addEventListener("click", (e) => {
        if (e.target === dlg) dlg.close();
      });
    }

    const principal = getActivePrincipal(config) || "";
    const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
    let activeDomain = domainHint || "";

    const render = async () => {
      dlg.innerHTML = `<div class="portico-access-modal-body"><div class="w-row" style="align-items:center;"><h3 style="margin:0;font-size:15px;">Weekly Domain Health Digest</h3><button type="button" class="btn btn-sm" data-dg-close>Close</button></div><div class="text-muted" style="font-size:12px;">Generating live domain digest…</div></div>`;
      dlg.querySelector("[data-dg-close]")?.addEventListener("click", () => dlg.close());
      if (!dlg.open) dlg.showModal();

      const sep = qs ? "&" : "?";
      const domQs = activeDomain ? `${sep}domain=${encodeURIComponent(activeDomain)}` : "";
      try {
        const res = await fetch(`/api/domains/digest${qs}${domQs}`, { cache: "no-store" });
        const d = await res.json().catch(() => ({}));
        if (!res.ok || d.ok === false) {
          dlg.innerHTML = `<div class="portico-access-modal-body"><div class="w-row"><h3 style="margin:0;font-size:15px;">Weekly Domain Health Digest</h3><button type="button" class="btn btn-sm" data-dg-close>Close</button></div><div class="text-muted">${escapeHtml(d.error || "Unable to build digest.")}</div></div>`;
          dlg.querySelector("[data-dg-close]")?.addEventListener("click", () => dlg.close());
          return;
        }
        activeDomain = d.domain_id || activeDomain;
        const mat = d.maturity || {};
        const dq = d.data_quality || {};
        const wav = d.waivers || {};
        const st = d.stewardship || {};
        const gaps = Array.isArray(d.top_search_gaps) ? d.top_search_gaps : [];
        const blockers = Array.isArray(d.cross_domain_blockers) ? d.cross_domain_blockers : [];
        const pillars = Array.isArray(mat.pillars) ? mat.pillars : [];

        const pillarCards = pillars
          .map((p) => {
            const cls = p.score_pct >= 90 ? "pill-healthy" : p.score_pct >= 75 ? "pill-warn" : "pill-danger";
            return `<div class="portico-card" style="padding:7px 9px;"><div class="w-row" style="align-items:center;gap:6px;"><strong style="font-size:11.5px;">${escapeHtml(p.label)}</strong><span class="pill ${cls} mono">${escapeHtml(String(p.score_pct))}%</span></div><div class="text-muted" style="font-size:11px;margin-top:3px;">${escapeHtml(String(p.passing_controls))}/${escapeHtml(String(p.total_controls))} controls · ${escapeHtml(p.maturity)}</div></div>`;
          })
          .join("");

        const gapsHtml =
          gaps.length === 0
            ? `<div class="text-muted" style="font-size:11.5px;">No unresolved search findability gaps this week.</div>`
            : gaps
                .map(
                  (g) => `<div style="font-size:12px;">• <span class="mono">${escapeHtml(g.query)}</span> <span class="pill mono" style="font-size:10px;">${escapeHtml(String(g.zero_result_count))} misses</span></div>`,
                )
                .join("");

        const blockersHtml =
          blockers.length === 0
            ? `<div class="text-muted" style="font-size:11.5px;">All cross-domain commitments on track.</div>`
            : blockers
                .map(
                  (b) => `<div style="font-size:12px;">• <strong>${escapeHtml(b.provider_domain)} → ${escapeHtml(b.consumer_domain)}</strong> <span class="pill pill-warn mono" style="font-size:10px;">${escapeHtml(b.status)}</span> ${escapeHtml(b.deliverable)}</div>`,
                )
                .join("");

        dlg.innerHTML = `<div class="portico-access-modal-body" style="max-height:82vh;overflow-y:auto;">
          <div class="w-row" style="align-items:center;gap:8px;flex-wrap:wrap;">
            <div>
              <h3 style="margin:0;font-size:15px;">Weekly Digest · ${escapeHtml(d.domain_name || activeDomain.toUpperCase())}</h3>
              <div class="text-muted" style="font-size:11.5px;">Overall Maturity <strong>${escapeHtml(String(mat.overall_pct ?? 0))}%</strong> (${escapeHtml(mat.delta_label || "steady")}) · ${escapeHtml(mat.maturity_label || "")}</div>
            </div>
            <div class="w-inline" style="gap:6px;flex-wrap:wrap;">
              <button type="button" class="btn btn-sm" data-dg-copy>Copy Markdown</button>
              <button type="button" class="btn btn-sm btn-primary" data-dg-teams>Send to Teams</button>
              <button type="button" class="btn btn-sm" data-dg-close>Close</button>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;">
            <div class="portico-card" style="padding:8px 10px;"><div class="text-muted" style="font-size:11px;">Open DQ Incidents</div><strong style="font-size:16px;">${escapeHtml(String(dq.open_incidents ?? 0))}</strong><div class="text-muted" style="font-size:11px;">${escapeHtml(String(dq.critical_incidents ?? 0))} P1 · ${escapeHtml(String(dq.blind_spots ?? 0))} blind spots</div></div>
            <div class="portico-card" style="padding:8px 10px;"><div class="text-muted" style="font-size:11px;">Compliance Waivers</div><strong style="font-size:16px;">${escapeHtml(String(wav.active ?? 0))} active</strong><div class="text-muted" style="font-size:11px;">${escapeHtml(String(wav.pending ?? 0))} pending · ${escapeHtml(String(wav.expired ?? 0))} expired</div></div>
            <div class="portico-card" style="padding:8px 10px;"><div class="text-muted" style="font-size:11px;">Stewardship Queue</div><strong style="font-size:16px;">${escapeHtml(String(st.pending_metadata_reviews ?? 0))} drafts</strong><div class="text-muted" style="font-size:11px;">${escapeHtml(String(st.open_glossary_collisions ?? 0))} open collisions</div></div>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px;">${pillarCards}</div>
          <div class="portico-card" style="padding:9px 11px;">
            <strong style="font-size:12px;">Top Search Findability Gaps</strong>
            <div style="margin-top:5px;display:flex;flex-direction:column;gap:4px;">${gapsHtml}</div>
          </div>
          <div class="portico-card" style="padding:9px 11px;">
            <strong style="font-size:12px;">Cross-Domain Blockers &amp; Commitments</strong>
            <div style="margin-top:5px;display:flex;flex-direction:column;gap:4px;">${blockersHtml}</div>
          </div>
        </div>`;

        dlg.querySelector("[data-dg-close]")?.addEventListener("click", () => dlg.close());
        dlg.querySelector("[data-dg-copy]")?.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(d.markdown_summary || "");
            showToast("Copied Weekly Digest Markdown to clipboard");
          } catch {
            showToast("Digest ready (clipboard unavailable in this context)");
          }
        });
        dlg.querySelector("[data-dg-teams]")?.addEventListener("click", async (evBtn) => {
          const b = evBtn.currentTarget;
          b.disabled = true;
          b.textContent = "Dispatching…";
          try {
            const r = await fetch(`/api/ops/connectors/microsoft_teams/test${qs}`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                title: `Weekly Health Digest — ${d.domain_name || activeDomain.toUpperCase()}`,
                summary: d.markdown_summary || "Weekly domain health digest",
                domain_id: activeDomain,
                severity: (dq.critical_incidents || 0) > 0 ? "warning" : "info",
              }),
            });
            const resp = await r.json().catch(() => ({}));
            if (r.ok && resp.ok !== false) {
              showToast(resp.message || "Dispatched Weekly Digest Adaptive Card to Microsoft Teams");
            } else {
              showToast(resp.error || "Teams connector dispatch unavailable");
            }
          } finally {
            b.disabled = false;
            b.textContent = "Send to Teams";
          }
        });
      } catch (err) {
        dlg.innerHTML = `<div class="portico-access-modal-body"><div class="w-row"><h3 style="margin:0;font-size:15px;">Weekly Domain Health Digest</h3><button type="button" class="btn btn-sm" data-dg-close>Close</button></div><div class="text-muted">${escapeHtml(err?.message || "Failed loading digest")}</div></div>`;
        dlg.querySelector("[data-dg-close]")?.addEventListener("click", () => dlg.close());
      }
    };

    await render();
  };

  document.addEventListener("click", (ev) => {
    const trigger = ev.target?.closest?.('a[href="#weekly-digest"], [data-open-weekly-digest]');
    if (!trigger) return;
    ev.preventDefault();
    const domAttr = trigger.getAttribute("data-domain-id") || "";
    const pathMatch = window.location.pathname.match(/^\/domains\/([^/]+)/);
    const dom = domAttr || (pathMatch ? decodeURIComponent(pathMatch[1]) : "");
    openDigest(dom);
  });
}

function wireCompositeBindingBuilder() {
  if (window.__porticoCompositeBindingWired) return;
  window.__porticoCompositeBindingWired = true;

  const syncDatalist = (form) => {
    if (!form) return;
    const dl = form.querySelector("#portico-glossary-column-options");
    const assetSel = form.querySelector('select[name="target_asset_id"]');
    if (!dl || !assetSel) return;
    let map = {};
    try {
      map = JSON.parse(form.getAttribute("data-asset-columns") || "{}");
    } catch {
      map = {};
    }
    const cols = Array.isArray(map[assetSel.value]) ? map[assetSel.value] : [];
    dl.innerHTML = cols.map((c) => `<option value="${escapeHtml(c)}"></option>`).join("");
  };

  const updatePreview = (form) => {
    if (!form) return;
    const prev = form.querySelector("[data-binding-comp-preview]");
    if (!prev) return;
    const slug = (form.getAttribute("data-term-slug") || "term").replace(/-/g, "_");
    const rows = Array.from(form.querySelectorAll("[data-binding-comp-row]"));
    const parts = rows.map((r) => {
      const col = (r.querySelector("[data-comp-column]")?.value || "").trim() || "?";
      const slot = (r.querySelector("[data-comp-slot]")?.value || "").trim() || col;
      return `${slot} = ${col}`;
    });
    prev.textContent = `${slug} = { ${parts.join(", ")} }`;
  };

  const syncAllForms = () => {
    document.querySelectorAll('form[data-stewardship-form="add-binding"]').forEach((form) => {
      syncDatalist(form);
      updatePreview(form);
    });
  };
  syncAllForms();
  document.addEventListener("portico:morphed", syncAllForms);

  document.addEventListener("change", (ev) => {
    const sel = ev.target?.closest?.('form[data-stewardship-form="add-binding"] select[name="target_asset_id"]');
    if (sel) {
      syncDatalist(sel.form);
      return;
    }
    const compCtrl = ev.target?.closest?.('form[data-stewardship-form="add-binding"] [data-comp-role]');
    if (compCtrl) updatePreview(compCtrl.closest("form"));
  });

  document.addEventListener("input", (ev) => {
    const inp = ev.target?.closest?.('form[data-stewardship-form="add-binding"] [data-comp-slot], form[data-stewardship-form="add-binding"] [data-comp-column]');
    if (inp) updatePreview(inp.closest("form"));
  });

  document.addEventListener("click", (ev) => {
    const modeBtn = ev.target?.closest?.("[data-binding-mode-toggle]");
    if (modeBtn) {
      ev.preventDefault();
      const form = modeBtn.closest('form[data-stewardship-form="add-binding"]');
      if (!form) return;
      const mode = modeBtn.getAttribute("data-binding-mode-toggle") === "composite" ? "composite" : "single";
      form.setAttribute("data-binding-mode", mode);
      form.querySelectorAll("[data-binding-mode-toggle]").forEach((b) => {
        const active = b.getAttribute("data-binding-mode-toggle") === mode;
        b.classList.toggle("btn-primary", active);
        b.setAttribute("aria-pressed", active ? "true" : "false");
      });
      const singlePanel = form.querySelector("[data-binding-single-panel]");
      const singleInput = form.querySelector('input[name="target_field_or_metric"]');
      const compPanel = form.querySelector("[data-binding-composite-panel]");
      if (singlePanel) singlePanel.hidden = mode === "composite";
      if (singleInput) {
        if (mode === "composite") singleInput.removeAttribute("required");
        else singleInput.setAttribute("required", "true");
      }
      if (compPanel) compPanel.hidden = mode !== "composite";
      syncDatalist(form);
      updatePreview(form);
      return;
    }

    const addBtn = ev.target?.closest?.("[data-binding-add-comp]");
    if (addBtn) {
      ev.preventDefault();
      const form = addBtn.closest('form[data-stewardship-form="add-binding"]');
      const list = form?.querySelector("[data-binding-comp-list]");
      if (!form || !list) return;
      const row = document.createElement("div");
      row.className = "portico-comp-row";
      row.setAttribute("data-binding-comp-row", "true");
      row.innerHTML = `
        <input type="text" class="portico-wf-control" data-comp-slot="true" placeholder="Slot (e.g. unit, currency, as_of)" />
        <select class="portico-wf-control" data-comp-role="true">
          <option value="value">Value</option>
          <option value="unit_of_measure">Unit of Measure</option>
          <option value="currency">Currency</option>
          <option value="temporal_context">Temporal Context</option>
          <option value="basis">Basis / Weight</option>
          <option value="qualifier" selected>Qualifier / Context</option>
        </select>
        <input type="text" class="portico-wf-control mono" data-comp-column="true" list="portico-glossary-column-options" placeholder="Physical column name" />
        <button type="button" class="btn btn-sm" data-binding-remove-comp="true" aria-label="Remove column">×</button>
      `;
      list.appendChild(row);
      updatePreview(form);
      row.querySelector("[data-comp-slot]")?.focus();
      return;
    }

    const rmBtn = ev.target?.closest?.("[data-binding-remove-comp]");
    if (rmBtn) {
      ev.preventDefault();
      const form = rmBtn.closest('form[data-stewardship-form="add-binding"]');
      const list = form?.querySelector("[data-binding-comp-list]");
      if (!form || !list) return;
      const rows = list.querySelectorAll("[data-binding-comp-row]");
      if (rows.length <= 2) {
        showToast("Composite mappings require at least 2 columns.");
        return;
      }
      rmBtn.closest("[data-binding-comp-row]")?.remove();
      updatePreview(form);
    }
  });
}

if (typeof document !== "undefined") {
  bootstrapPortalShell();
}
