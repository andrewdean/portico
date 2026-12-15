/**
 * Portico Portal Framework — Persona Landing Pages & Workflow Form Drawer Controller
 * Brand-neutral, zero external dependencies, WCAG 2.2 AA accessible, and RTL-aware.
 * Pure helpers (`formatCountdown`, `buildTaskActionsJson`, `normalizeFormSchemaForWidget`)
 * can be imported directly in both browsers and Node.js unit tests.
 */
import {
  buildApiHeaders,
  buildApiQuery,
  buildPortalHref as buildSharedPortalHref,
  escapeHtml,
  getActivePrincipal,
  getActiveTenant,
  refreshMainFragment,
  showToast,
} from "./portico-shell-core.js";

const PREFS_KEY = "portico.prefs.v1";
const WORKFLOW_DRAWER_ID = "portico-workflow-drawer";
const WORKFLOW_RELOAD_SHORT_MS = 450;
const WORKFLOW_RELOAD_MEDIUM_MS = 500;
const WORKFLOW_RELOAD_LONG_MS = 650;
const PREF_SAVE_RACE_TIMEOUT_MS = 250;

export const REASSIGN_ROLE_OPTIONS = Object.freeze([
  { value: "data_owner", label: "Data Owner (data_owner)" },
  { value: "data_steward", label: "Data Steward (data_steward)" },
  { value: "data_sme", label: "Data SME (data_sme)" },
  { value: "data_governor", label: "Data Governor (data_governor)" },
  { value: "enterprise_data_governor", label: "Enterprise Data Governor (enterprise_data_governor)" },
  { value: "product_creator", label: "Product Creator (product_creator)" },
  { value: "data_consumer", label: "Data Consumer (data_consumer)" },
]);

/**
 * Return true if the given portal pathname should live-refresh on `workflow_updated` events.
 */
export function isWorkflowSyncPath(pathname) {
  const path = String(pathname || "").trim();
  return (
    path === "/workflows" ||
    path.startsWith("/workflows/") ||
    path === "/home" ||
    path.startsWith("/home/")
  );
}

/**
 * Format a concise, brand-neutral toast message for a `portico.event.v1.workflow_updated` payload.
 */
export function formatWorkflowUpdateToast(detail) {
  const d = detail && typeof detail === "object" ? detail : {};
  if (typeof d.message === "string" && d.message.trim()) {
    return d.message.trim();
  }
  const action =
    typeof d.action === "string" && d.action.trim()
      ? d.action.trim().replace(/_/g, " ")
      : "updated";
  const actor = typeof d.actor === "string" && d.actor.trim() ? d.actor.trim() : "";
  if (actor) {
    return `Workflow updated: ${action} by ${actor}`;
  }
  if (typeof d.instance_id === "string" && d.instance_id.trim()) {
    return `Workflow updated: ${action} (${d.instance_id.trim()})`;
  }
  return `Workflow updated: ${action}`;
}

const OUTCOME_PRESETS = Object.freeze({
  approved: { label: "Approve", style: "primary", requires_valid_form: true },
  approve: { label: "Approve", style: "primary", requires_valid_form: true },
  rejected: { label: "Reject", style: "danger", requires_valid_form: false },
  reject: { label: "Reject", style: "danger", requires_valid_form: false },
  changes_requested: { label: "Request Changes", style: "default", requires_valid_form: true },
  request_changes: { label: "Request Changes", style: "default", requires_valid_form: true },
  acknowledged: { label: "Acknowledge", style: "primary", requires_valid_form: true },
  acknowledge: { label: "Acknowledge", style: "primary", requires_valid_form: true },
  completed: { label: "Complete Task", style: "primary", requires_valid_form: true },
  complete: { label: "Complete Task", style: "primary", requires_valid_form: true },
  submit: { label: "Submit", style: "primary", requires_valid_form: true },
});

function titleCaseOutcome(raw) {
  return String(raw || "")
    .trim()
    .split(/[_\-\s]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(" ");
}

function formatDurationSeconds(absSecs) {
  const total = Math.max(0, Math.floor(absSecs));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  if (mins > 0) return `${mins}m`;
  return `${secs}s`;
}

/**
 * Format an SLA countdown label from a due Unix timestamp (seconds) and current Unix timestamp.
 */
export function formatCountdown(dueUnix, nowUnix = Math.floor(Date.now() / 1000)) {
  if (dueUnix === null || dueUnix === undefined || dueUnix === "") {
    return "No SLA";
  }
  const due = Number(dueUnix);
  if (!Number.isFinite(due) || due <= 0) {
    return "No SLA";
  }
  const nowNum = Number(nowUnix);
  const now = Number.isFinite(nowNum) ? Math.floor(nowNum) : Math.floor(Date.now() / 1000);
  const diff = Math.floor(due) - now;
  if (diff === 0) return "Due now";
  if (diff < 0) return `Overdue by ${formatDurationSeconds(Math.abs(diff))}`;
  return `${formatDurationSeconds(diff)} left`;
}

/**
 * Convert an array of allowed workflow task outcome strings (or action spec objects) into
 * the JSON string expected by `<portico-workflow-form actions-json="...">`.
 */
export function buildTaskActionsJson(outcomes) {
  if (!Array.isArray(outcomes) || outcomes.length === 0) {
    return "[]";
  }
  const seen = new Set();
  const specs = [];
  for (const item of outcomes) {
    let outcome = "";
    let customLabel = "";
    let customStyle = "";
    let customRequiresValid;

    if (typeof item === "string") {
      outcome = item.trim();
    } else if (item && typeof item === "object") {
      outcome = typeof item.outcome === "string" ? item.outcome.trim() : "";
      customLabel = typeof item.label === "string" ? item.label.trim() : "";
      customStyle = typeof item.style === "string" ? item.style.trim() : "";
      if (typeof item.requires_valid_form === "boolean") {
        customRequiresValid = item.requires_valid_form;
      }
    }
    if (!outcome || seen.has(outcome)) continue;
    seen.add(outcome);

    const preset = OUTCOME_PRESETS[outcome.toLowerCase()] || null;
    specs.push({
      outcome,
      label: customLabel || preset?.label || titleCaseOutcome(outcome),
      style: customStyle || preset?.style || "default",
      requires_valid_form:
        typeof customRequiresValid === "boolean"
          ? customRequiresValid
          : preset
            ? preset.requires_valid_form
            : true,
    });
  }
  return JSON.stringify(specs);
}

/**
 * Normalize either nested `portico-core` FormSchema JSON (`field.kind = { type, ... }`) or
 * pre-flattened `<portico-workflow-form>` schema JSON (`field.kind = "text"`) into the flat
 * structure consumed by `<portico-workflow-form>`.
 */
export function normalizeFormSchemaForWidget(rawSchema, fallbackTitle = "Workflow Form") {
  let parsed = rawSchema;
  if (typeof rawSchema === "string") {
    try {
      parsed = JSON.parse(rawSchema);
    } catch {
      parsed = null;
    }
  }
  if (!parsed || typeof parsed !== "object") {
    return {
      id: "workflow-form",
      title: fallbackTitle,
      description: "",
      fields: [],
    };
  }
  const fields = Array.isArray(parsed.fields)
    ? parsed.fields
        .filter((f) => f && typeof f === "object" && typeof f.key === "string" && f.key.trim())
        .map((f) => {
          if (f.kind && typeof f.kind === "object" && !Array.isArray(f.kind)) {
            const kindObj = f.kind;
            const kindType = String(kindObj.type || "text");
            const out = {
              ...kindObj,
              key: f.key,
              label: f.label || f.key,
              help_text: f.help_text || "",
              required: Boolean(f.required),
              kind: kindType,
            };
            delete out.type;
            if (f.default_value !== undefined) out.default_value = f.default_value;
            else if (f.default !== undefined) out.default_value = f.default;
            if (f.value !== undefined) out.value = f.value;
            if (f.visible_when && typeof f.visible_when === "object") {
              out.visible_when_field = String(f.visible_when.field || "");
              out.visible_when_equals = String(f.visible_when.equals ?? "true");
              out.branch_label = String(f.visible_when.branch_label || "");
            }
            return out;
          }
          return {
            ...f,
            key: f.key,
            label: f.label || f.key,
            help_text: f.help_text || "",
            required: Boolean(f.required),
            kind: typeof f.kind === "string" ? f.kind : "text",
          };
        })
    : [];

  return {
    id: String(parsed.id || parsed.schema_id || "workflow-form"),
    title: String(parsed.title || fallbackTitle),
    description: String(parsed.description || ""),
    fields,
  };
}

function buildWorkflowApiQuery(principal, config = {}) {
  const cfg = principal ? { ...config, defaultPrincipal: principal } : config;
  const el = principal ? { dataset: { principal } } : null;
  return buildApiQuery(cfg, {}, el);
}

function buildWorkflowApiHeaders(config = {}, extra = {}) {
  return buildApiHeaders(config, extra);
}

function buildPortalHref(path, principal, extraParams = {}) {
  const el = principal ? { dataset: { principal } } : null;
  return buildSharedPortalHref(path, {}, extraParams, el);
}

function isReadOnlySession() {
  return document.documentElement?.dataset?.readOnly === "true";
}

function slaToneClass(dueUnix, nowUnix = Math.floor(Date.now() / 1000)) {
  if (dueUnix === null || dueUnix === undefined || dueUnix === "") return "pill";
  const due = Number(dueUnix);
  if (!Number.isFinite(due) || due <= 0) return "pill";
  const diff = Math.floor(due) - nowUnix;
  if (diff <= 0) return "pill pill-danger";
  if (diff <= 7200) return "pill pill-warning";
  return "pill pill-info";
}

function parseJsonSafe(raw, fallback) {
  if (raw && typeof raw === "object") return raw;
  if (typeof raw !== "string" || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

async function ensureWorkflowFormComponentLoaded() {
  if (typeof customElements === "undefined" || customElements.get("portico-workflow-form")) {
    return;
  }
  const assetV =
    document.querySelector('meta[name="portico-asset-v"]')?.getAttribute("content") || "1";
  try {
    await import(`/static/gen/WorkflowForm.js?v=${encodeURIComponent(assetV)}`);
  } catch {
    /* component may be bundled via another widget entry */
  }
}

function ensureWorkflowDrawer() {
  let dialog = document.getElementById(WORKFLOW_DRAWER_ID);
  if (!dialog) {
    dialog = document.createElement("dialog");
    dialog.id = WORKFLOW_DRAWER_ID;
    dialog.className = "portico-workflow-drawer";
    dialog.setAttribute("aria-labelledby", "portico-wf-drawer-title");
    dialog.innerHTML = `<div class="portico-workflow-drawer-shell">
      <header class="portico-workflow-drawer-header">
        <div class="portico-workflow-drawer-head-main">
          <div id="portico-wf-drawer-badges" class="portico-workflow-drawer-badges"></div>
          <h2 id="portico-wf-drawer-title" class="portico-workflow-drawer-title">Workflow Task</h2>
          <p id="portico-wf-drawer-subtitle" class="portico-workflow-drawer-subtitle"></p>
        </div>
        <div class="portico-workflow-drawer-head-actions">
          <a id="portico-wf-drawer-instance-link" class="btn btn-sm" hidden>View Instance</a>
          <button type="button" id="portico-wf-drawer-close" class="portico-slot-btn" data-wf-drawer-close="true" aria-label="Close workflow drawer">Close</button>
        </div>
      </header>
      <div id="portico-wf-drawer-status" class="portico-sr-live" role="status" aria-live="polite"></div>
      <div id="portico-wf-drawer-body" class="portico-workflow-drawer-body"></div>
    </div>`;
    document.body.appendChild(dialog);
  }
  return dialog;
}

function setDrawerAnnouncement(msg) {
  const statusEl = document.getElementById("portico-wf-drawer-status");
  if (statusEl) statusEl.textContent = msg;
}

/**
 * Merge an optional `data-workflow-defaults` JSON string or plain object into normalized
 * start-form fields so matching fields render pre-populated in the start workflow drawer.
 * Non-object values (primitives, arrays, null, invalid JSON) are safely ignored.
 */
export function applyWorkflowStartDefaults(fields, rawDefaults) {
  const list = Array.isArray(fields) ? fields : [];
  const parsed = parseJsonSafe(rawDefaults, null);
  const defaults =
    parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  if (!defaults) {
    return { fields: list, matchedCount: 0, defaults: null };
  }
  let matchedCount = 0;
  const merged = list.map((field) => {
    if (!field || typeof field !== "object" || typeof field.key !== "string") {
      return field;
    }
    if (!Object.prototype.hasOwnProperty.call(defaults, field.key)) {
      return field;
    }
    const nextVal = defaults[field.key];
    if (nextVal === undefined || nextVal === null) {
      return field;
    }
    matchedCount += 1;
    return {
      ...field,
      value: nextVal,
      default_value: nextVal,
    };
  });
  return { fields: merged, matchedCount, defaults };
}

export function buildStartFieldHtml(field, idx = 0) {
  const inputId = `portico-wf-start-f-${idx}-${field.key.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
  const reqAttr = field.required ? " required" : "";
  const reqBadge = field.required ? `<span class="pill pill-warning">Required</span>` : "";
  const helpHtml = field.help_text
    ? `<small class="text-muted">${escapeHtml(field.help_text)}</small>`
    : "";
  const rawDefault =
    field.value !== undefined && field.value !== null
      ? field.value
      : field.default_value !== undefined && field.default_value !== null
        ? field.default_value
        : undefined;
  const defaultVal =
    rawDefault !== undefined
      ? Array.isArray(rawDefault)
        ? rawDefault.map((v) => String(v)).join(",")
        : String(rawDefault)
      : "";
  const isCheckedDefault =
    rawDefault === true ||
    (typeof rawDefault === "string" && rawDefault.trim().toLowerCase() === "true");

  if (field.kind === "read_only_context") {
    return `<div class="w-card">
      <div class="w-row">
        <span class="text-muted">${escapeHtml(field.label)}</span>
        <span class="pill pill-info mono">${escapeHtml(defaultVal)}</span>
      </div>
    </div>`;
  }

  let controlHtml = "";
  switch (field.kind) {
    case "integer": {
      const minAttr = field.min !== undefined && field.min !== null ? ` min="${escapeHtml(field.min)}"` : "";
      const maxAttr = field.max !== undefined && field.max !== null ? ` max="${escapeHtml(field.max)}"` : "";
      controlHtml = `<input id="${inputId}" name="${escapeHtml(field.key)}" type="number" step="1"${minAttr}${maxAttr} class="portico-wf-control" placeholder="Enter whole number..." value="${escapeHtml(defaultVal)}"${reqAttr} />`;
      break;
    }
    case "decimal": {
      const minAttr = field.min !== undefined && field.min !== null ? ` min="${escapeHtml(field.min)}"` : "";
      const maxAttr = field.max !== undefined && field.max !== null ? ` max="${escapeHtml(field.max)}"` : "";
      controlHtml = `<input id="${inputId}" name="${escapeHtml(field.key)}" type="number" step="any"${minAttr}${maxAttr} class="portico-wf-control" placeholder="Enter numeric value..." value="${escapeHtml(defaultVal)}"${reqAttr} />`;
      break;
    }
    case "boolean": {
      const checked = isCheckedDefault ? " checked" : "";
      const labelTxt = field.true_label || "Yes";
      controlHtml = `<label class="portico-wf-attestation-box"><input id="${inputId}" name="${escapeHtml(field.key)}" type="checkbox"${checked} /><span>${escapeHtml(labelTxt)}</span></label>`;
      break;
    }
    case "attestation": {
      const checked = isCheckedDefault ? " checked" : "";
      const stmt = field.statement || field.label;
      controlHtml = `<label class="portico-wf-attestation-box"><input id="${inputId}" name="${escapeHtml(field.key)}" type="checkbox"${checked}${reqAttr} /><span>${escapeHtml(stmt)}</span></label>`;
      break;
    }
    case "single_select": {
      const opts = Array.isArray(field.options) ? field.options : [];
      const optHtml = [
        `<option value="">— Select an option —</option>`,
        ...opts.map((opt) => {
          const v = typeof opt === "object" ? String(opt.value ?? "") : String(opt);
          const l = typeof opt === "object" ? opt.label || opt.value : String(opt);
          const sel = v === defaultVal ? " selected" : "";
          return `<option value="${escapeHtml(v)}"${sel}>${escapeHtml(l)}</option>`;
        }),
      ].join("");
      controlHtml = `<select id="${inputId}" name="${escapeHtml(field.key)}" class="portico-wf-control"${reqAttr}>${optHtml}</select>`;
      break;
    }
    case "multi_select": {
      const opts = Array.isArray(field.options) ? field.options : [];
      const selected = new Set(
        Array.isArray(rawDefault)
          ? rawDefault.map((s) => String(s).trim()).filter(Boolean)
          : defaultVal
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean),
      );
      const boxes = opts
        .map((opt) => {
          const v = typeof opt === "object" ? String(opt.value ?? "") : String(opt);
          const l = typeof opt === "object" ? opt.label || opt.value : String(opt);
          const chk = selected.has(v) ? " checked" : "";
          return `<label class="portico-wf-check-chip"><input type="checkbox" name="${escapeHtml(field.key)}" value="${escapeHtml(v)}"${chk} /><span>${escapeHtml(l)}</span></label>`;
        })
        .join("");
      controlHtml = `<div class="w-inline" role="group" aria-label="${escapeHtml(field.label)}">${boxes}</div>`;
      break;
    }
    case "date_time":
    case "datetime":
      controlHtml = `<input id="${inputId}" name="${escapeHtml(field.key)}" type="datetime-local" class="portico-wf-control" value="${escapeHtml(defaultVal)}"${reqAttr} />`;
      break;
    default: {
      const ph = field.help_text
        ? `Click to type — ${field.help_text}`
        : `Click to enter ${field.label || field.key}...`;
      if (field.multiline) {
        controlHtml = `<textarea id="${inputId}" name="${escapeHtml(field.key)}" rows="4" class="portico-wf-control portico-wf-control-textarea" placeholder="${escapeHtml(ph)}"${reqAttr}>${escapeHtml(defaultVal)}</textarea>`;
      } else {
        controlHtml = `<input id="${inputId}" name="${escapeHtml(field.key)}" type="text" class="portico-wf-control" placeholder="${escapeHtml(ph)}" value="${escapeHtml(defaultVal)}"${reqAttr} />`;
      }
      break;
    }
  }

  const editBadge =
    field.kind === "text" || !field.kind || field.multiline
      ? `<span class="portico-wf-edit-badge">✎ Editable</span>`
      : "";

  return `<div class="portico-wf-field-group" data-field-key="${escapeHtml(field.key)}" data-field-kind="${escapeHtml(field.kind)}">
    <div class="portico-wf-field-head">
      <div class="portico-wf-field-label-group">
        <label for="${inputId}"><strong>${escapeHtml(field.label)}</strong></label>
        ${reqBadge}
      </div>
      ${editBadge}
    </div>
    ${helpHtml}
    ${controlHtml}
  </div>`;
}

function collectStartFormValues(formEl, fields) {
  const values = {};
  const errors = [];
  for (const field of fields) {
    if (field.kind === "read_only_context") continue;
    const key = field.key;
    if (field.kind === "multi_select") {
      const checked = Array.from(
        formEl.querySelectorAll(`input[type="checkbox"][name="${CSS.escape(key)}"]:checked`),
      ).map((el) => el.value);
      if (field.required && checked.length === 0) {
        errors.push(`${field.label} requires at least one selection.`);
      }
      values[key] = checked;
      continue;
    }
    const input = formEl.elements.namedItem(key);
    if (!input) continue;

    if (field.kind === "boolean" || field.kind === "attestation") {
      const isChecked = Boolean(input.checked);
      if (field.kind === "attestation" && field.required && !isChecked) {
        errors.push(`${field.label} must be confirmed.`);
      }
      values[key] = isChecked;
      continue;
    }

    const raw = String(input.value ?? "").trim();
    if (!raw) {
      if (field.required) {
        errors.push(`${field.label} is required.`);
      }
      continue;
    }

    if (field.kind === "integer") {
      const n = Number.parseInt(raw, 10);
      if (!Number.isFinite(n)) {
        errors.push(`${field.label} must be a valid integer.`);
      } else {
        values[key] = n;
      }
    } else if (field.kind === "decimal") {
      const n = Number.parseFloat(raw);
      if (!Number.isFinite(n)) {
        errors.push(`${field.label} must be a valid decimal number.`);
      } else {
        values[key] = n;
      }
    } else {
      values[key] = raw;
    }
  }
  return { values, errors };
}

const wiredDocuments = new WeakSet();

/**
 * Wire Persona Landing Pages, Inbox Filtering, Workflow Form Drawer, Start Workflow Drawer,
 * SLA Timer Tick, and Workspace Cloning interactions.
 */
export function initPersonaAndWorkflows(config = {}) {
  if (typeof document === "undefined" || wiredDocuments.has(document)) return;
  wiredDocuments.add(document);

  let lastTriggerEl = null;

  const openDrawerDialog = (dialog, trigger) => {
    lastTriggerEl = trigger instanceof HTMLElement ? trigger : document.activeElement;
    if (!dialog.open) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }
    const closeBtn = dialog.querySelector("[data-wf-drawer-close]");
    closeBtn?.focus?.();
  };

  const closeDrawerDialog = () => {
    const dialog = document.getElementById(WORKFLOW_DRAWER_ID);
    if (dialog?.open) {
      dialog.close();
    }
  };

  const attachDrawerEvents = (dialog) => {
    if (dialog.dataset.porticoDrawerBound === "true") return;
    dialog.dataset.porticoDrawerBound = "true";

    dialog.addEventListener("close", () => {
      if (lastTriggerEl && typeof lastTriggerEl.focus === "function" && lastTriggerEl.isConnected) {
        lastTriggerEl.focus();
      }
      lastTriggerEl = null;
    });

    // Backdrop click closes the slide-over dialog (native <dialog> targets itself outside shell).
    dialog.addEventListener("click", (ev) => {
      if (ev.target === dialog) {
        dialog.close();
        return;
      }
      if (ev.target instanceof Element && ev.target.closest("[data-wf-drawer-close]")) {
        dialog.close();
      }
    });
  };

  const existingDrawer = document.getElementById(WORKFLOW_DRAWER_ID);
  if (existingDrawer) attachDrawerEvents(existingDrawer);

  // Live SLA countdown refresh for any rendered countdown badges.
  const refreshCountdowns = () => {
    const nowUnix = Math.floor(Date.now() / 1000);
    document.querySelectorAll("[data-due-unix]").forEach((el) => {
      const due = el.getAttribute("data-due-unix");
      if (!due) return;
      el.textContent = formatCountdown(due, nowUnix);
      const num = Number(due);
      if (Number.isFinite(num) && num > 0) {
        const diff = Math.floor(num) - nowUnix;
        el.classList.toggle("is-overdue", diff <= 0);
        el.classList.toggle("is-urgent", diff > 0 && diff <= 7200);
      }
    });
  };
  refreshCountdowns();
  const countdownTimer = setInterval(refreshCountdowns, 30000);
  window.addEventListener("pagehide", () => clearInterval(countdownTimer), { once: true });

  // Open a workflow task in #portico-workflow-drawer with <portico-workflow-form>.
  const openTaskDrawer = async (taskId, triggerBtn) => {
    const principal = getActivePrincipal(config, triggerBtn);
    const dialog = ensureWorkflowDrawer();
    attachDrawerEvents(dialog);

    const badgesEl = dialog.querySelector("#portico-wf-drawer-badges");
    const titleEl = dialog.querySelector("#portico-wf-drawer-title");
    const subtitleEl = dialog.querySelector("#portico-wf-drawer-subtitle");
    const instanceLink = dialog.querySelector("#portico-wf-drawer-instance-link");
    const bodyEl = dialog.querySelector("#portico-wf-drawer-body");

    if (badgesEl) badgesEl.replaceChildren();
    if (titleEl) titleEl.textContent = `Loading task ${taskId}…`;
    if (subtitleEl) subtitleEl.textContent = "";
    if (instanceLink) instanceLink.hidden = true;
    if (bodyEl) {
      bodyEl.innerHTML = `<div class="portico-slot-skeleton" aria-busy="true" aria-label="Loading workflow task">
        <div class="portico-skel-bar" style="width:45%;"></div>
        <div class="portico-skel-bar" style="width:100%;height:18px;"></div>
        <div class="portico-skel-bar" style="width:76%;"></div>
      </div>`;
    }

    openDrawerDialog(dialog, triggerBtn);
    setDrawerAnnouncement(`Loading workflow task ${taskId}`);

    try {
      const qs = buildWorkflowApiQuery(principal, config);
      const [res] = await Promise.all([
        fetch(`/api/workflows/tasks/${encodeURIComponent(taskId)}${qs}`, {
          cache: "no-store",
          headers: buildWorkflowApiHeaders(config),
        }),
        ensureWorkflowFormComponentLoaded(),
      ]);
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) {
        const errMsg = data?.error || data?.message || `Unable to load task ${taskId} (HTTP ${res.status})`;
        if (titleEl) titleEl.textContent = `Task ${taskId}`;
        if (bodyEl) {
          bodyEl.innerHTML = `<div class="portico-denied-note" role="alert">${escapeHtml(errMsg)}</div>`;
        }
        setDrawerAnnouncement(errMsg);
        return;
      }

      const task = data.task && typeof data.task === "object" ? data.task : data;
      const title = task.title || data.title || taskId;
      const workflowName =
        data.workflow_name ||
        data.definition_name ||
        data.definition_title ||
        task.workflow_name ||
        data.definition_id ||
        "";
      const instanceId = task.instance_id || data.instance_id || "";
      const taskKind = task.kind || task.task_kind || data.task_kind || "";
      const status = String(task.status || data.status || "open").toLowerCase();
      const dueUnix = task.due_at_unix ?? data.due_at_unix ?? null;
      const escalationTier = Number(task.escalation_tier ?? data.escalation_tier ?? 0);
      const allowedOutcomes = Array.isArray(data.allowed_outcomes)
        ? data.allowed_outcomes
        : Array.isArray(task.allowed_outcomes)
          ? task.allowed_outcomes
          : [];
      const readOnly =
        isReadOnlySession() || Boolean(data.read_only) || allowedOutcomes.length === 0;

      if (titleEl) titleEl.textContent = title;
      if (subtitleEl) {
        const parts = [workflowName, task.step_id ? `step: ${task.step_id}` : "", `task: ${taskId}`].filter(
          Boolean,
        );
        subtitleEl.textContent = parts.join(" · ");
      }

      if (badgesEl) {
        const badgeHtml = [];
        if (workflowName) {
          badgeHtml.push(`<span class="pill pill-primary">${escapeHtml(workflowName)}</span>`);
        }
        if (taskKind) {
          badgeHtml.push(`<span class="pill pill-accent">${escapeHtml(taskKind.replace(/_/g, " "))}</span>`);
        }
        if (dueUnix !== null && dueUnix !== undefined && Number(dueUnix) > 0) {
          const slaCls = slaToneClass(dueUnix);
          badgeHtml.push(
            `<span class="${slaCls} mono" data-due-unix="${escapeHtml(dueUnix)}">${escapeHtml(formatCountdown(dueUnix))}</span>`,
          );
        }
        if (escalationTier > 0 || status === "escalated") {
          const tierLabel = escalationTier > 0 ? `Escalated · T${escalationTier}` : "Escalated";
          badgeHtml.push(`<span class="pill pill-danger">${escapeHtml(tierLabel)}</span>`);
        }
        if (readOnly) {
          badgeHtml.push(`<span class="pill pill-warning">Read-Only</span>`);
        }
        badgesEl.innerHTML = badgeHtml.join("");
      }

      if (instanceLink) {
        if (instanceId) {
          instanceLink.href = buildPortalHref(
            `/workflows/${encodeURIComponent(instanceId)}`,
            principal,
          );
          instanceLink.hidden = false;
        } else {
          instanceLink.hidden = true;
        }
      }

      const rawSchema = data.form_schema ?? task.form_schema ?? data.schema ?? null;
      const normalizedSchema = normalizeFormSchemaForWidget(rawSchema, title);
      const initialValues = data.initial_values ?? task.initial_values ?? data.state_values ?? {};
      const actionsJson = buildTaskActionsJson(allowedOutcomes);

      if (bodyEl) {
        bodyEl.replaceChildren();
        const formEl = document.createElement("portico-workflow-form");
        formEl.setAttribute("api-base", "");
        formEl.setAttribute("task-id", taskId);
        formEl.setAttribute("principal", principal);
        formEl.setAttribute("task-kind", taskKind);
        formEl.setAttribute("schema-json", JSON.stringify(normalizedSchema));
        formEl.setAttribute("initial-values-json", JSON.stringify(initialValues || {}));
        formEl.setAttribute("actions-json", actionsJson);
        formEl.setAttribute("read-only", readOnly ? "true" : "false");
        bodyEl.appendChild(formEl);
      }

      setDrawerAnnouncement(`Loaded workflow task ${title}`);
    } catch (err) {
      const msg = `Failed to load workflow task ${taskId}: ${String(err?.message ?? err)}`;
      if (bodyEl) {
        bodyEl.innerHTML = `<div class="portico-denied-note" role="alert">${escapeHtml(msg)}</div>`;
      }
      setDrawerAnnouncement(msg);
    }
  };

  // Start a new workflow instance directly or via a start form in #portico-workflow-drawer.
  const startWorkflowInstance = async (defId, defName, principal, values, domainScope) => {
    const qs = buildWorkflowApiQuery(principal, config);
    const payload = {
      definition_id: defId,
      initial_values: values || {},
    };
    if (domainScope) {
      payload.domain_scope = parseJsonSafe(domainScope, domainScope);
    }
    const res = await fetch(`/api/workflows/instances${qs}`, {
      method: "POST",
      headers: buildWorkflowApiHeaders(config, { "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      throw new Error(data?.error || data?.message || `HTTP ${res.status}`);
    }
    const instanceId = data?.instance_id || data?.id || data?.instance?.instance_id || "";
    showToast(data?.message || `Started workflow ${defName || defId}`);
    closeDrawerDialog();
    if (instanceId) {
      window.location.href = buildPortalHref(
        `/workflows/${encodeURIComponent(instanceId)}`,
        principal,
      );
    } else {
      setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_SHORT_MS);
    }
  };

  const openStartWorkflowDrawer = async (defId, triggerBtn) => {
    if (isReadOnlySession()) {
      showToast("Read-only impersonation: starting workflows is blocked");
      return;
    }
    const principal = getActivePrincipal(config, triggerBtn);
    const domainScope = triggerBtn?.dataset?.domainScope || "";
    const parsedDefaults = parseJsonSafe(
      triggerBtn?.getAttribute?.("data-workflow-defaults"),
      null,
    );
    const workflowDefaults =
      parsedDefaults && typeof parsedDefaults === "object" && !Array.isArray(parsedDefaults)
        ? parsedDefaults
        : null;

    try {
      const qs = buildWorkflowApiQuery(principal, config);
      const res = await fetch(`/api/workflows/definitions${qs}`, {
        cache: "no-store",
        headers: buildWorkflowApiHeaders(config),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) {
        showToast(data?.error || `Unable to load workflow definitions (HTTP ${res.status})`);
        return;
      }

      const defs = Array.isArray(data)
        ? data
        : Array.isArray(data.definitions)
          ? data.definitions
          : [];
      const def = defs.find(
        (d) => d && (d.id === defId || d.def_id === defId || d.definition_id === defId),
      );
      if (!def) {
        showToast(`Workflow definition "${defId}" was not found`);
        return;
      }

      const defName = def.name || def.title || defId;
      const rawStartSchema =
        def.start_form_schema ||
        def.initial_form_schema ||
        (def.start_form_schema_id && def.form_schemas?.[def.start_form_schema_id]) ||
        null;
      const normalized = rawStartSchema
        ? normalizeFormSchemaForWidget(rawStartSchema, `Start ${defName}`)
        : null;

      if (!normalized || normalized.fields.length === 0) {
        await startWorkflowInstance(defId, defName, principal, workflowDefaults || {}, domainScope);
        return;
      }

      const { fields: prefilledFields, matchedCount } = applyWorkflowStartDefaults(
        normalized.fields,
        workflowDefaults,
      );
      normalized.fields = prefilledFields;

      const dialog = ensureWorkflowDrawer();
      attachDrawerEvents(dialog);

      const badgesEl = dialog.querySelector("#portico-wf-drawer-badges");
      const titleEl = dialog.querySelector("#portico-wf-drawer-title");
      const subtitleEl = dialog.querySelector("#portico-wf-drawer-subtitle");
      const instanceLink = dialog.querySelector("#portico-wf-drawer-instance-link");
      const bodyEl = dialog.querySelector("#portico-wf-drawer-body");

      if (badgesEl) {
        const ver = def.version ? `<span class="pill mono">v${escapeHtml(def.version)}</span>` : "";
        const prefilledBadge =
          matchedCount > 0 ? `<span class="pill pill-info">Pre-filled</span>` : "";
        badgesEl.innerHTML = `<span class="pill pill-primary">New Workflow</span>${ver}${prefilledBadge}`;
      }
      if (titleEl) titleEl.textContent = normalized.title || `Start ${defName}`;
      if (subtitleEl) subtitleEl.textContent = normalized.description || def.description || defId;
      if (instanceLink) instanceLink.hidden = true;

      if (bodyEl) {
        await ensureWorkflowFormComponentLoaded();
        const formEl = document.createElement("portico-workflow-form");
        const startActions = [
          {
            outcome: "start",
            label: `Start ${defName}`,
            style: "primary",
            requires_valid_form: true,
          },
        ];
        formEl.setAttribute("mode", "start");
        formEl.setAttribute("def-id", defId);
        formEl.setAttribute("principal", principal);
        formEl.setAttribute("task-kind", "start");
        formEl.setAttribute("schema-json", JSON.stringify(normalized));
        formEl.setAttribute("initial-values-json", JSON.stringify(workflowDefaults || {}));
        formEl.setAttribute("actions-json", JSON.stringify(startActions));
        formEl.setAttribute("read-only", "false");

        formEl.addEventListener("portico.event.v1.workflow_started", (ev) => {
          const detail = parseJsonSafe(ev?.detail, ev?.detail || {});
          const instanceId = detail?.instance_id || "";
          const msg = detail?.message || `Started workflow ${defName}`;
          showToast(msg);
          setDrawerAnnouncement(msg);
          window.dispatchEvent(
            new CustomEvent("portico.event.v1.workflow_updated", {
              detail: { action: "started", instance_id: instanceId, actor: principal, source: "local" },
            }),
          );
          closeDrawerDialog();
          if (instanceId) {
            window.location.href = buildPortalHref(
              `/workflows/${encodeURIComponent(instanceId)}`,
              principal,
            );
          } else {
            setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_SHORT_MS);
          }
        });

        const footer = document.createElement("div");
        footer.className = "w-inline portico-wf-start-actions";
        footer.innerHTML = `<button type="button" class="btn" data-wf-drawer-close="true">Cancel</button>`;

        bodyEl.innerHTML = "";
        bodyEl.appendChild(formEl);
        bodyEl.appendChild(footer);
      }

      openDrawerDialog(dialog, triggerBtn);
      setDrawerAnnouncement(`Start workflow form opened for ${defName}`);
    } catch (err) {
      showToast(`Unable to start workflow: ${String(err?.message ?? err)}`);
    }
  };

  // Open Task Reassignment form inside #portico-workflow-drawer.
  const openReassignTaskDrawer = (taskId, taskTitle, instanceVersion, triggerBtn) => {
    if (isReadOnlySession()) {
      showToast("Read-only impersonation: reassigning tasks is blocked");
      return;
    }
    const principal = getActivePrincipal(config, triggerBtn);
    const expectedVersion =
      Number.isFinite(Number(instanceVersion)) && Number(instanceVersion) > 0
        ? Math.floor(Number(instanceVersion))
        : 1;

    const dialog = ensureWorkflowDrawer();
    attachDrawerEvents(dialog);

    const badgesEl = dialog.querySelector("#portico-wf-drawer-badges");
    const titleEl = dialog.querySelector("#portico-wf-drawer-title");
    const subtitleEl = dialog.querySelector("#portico-wf-drawer-subtitle");
    const instanceLink = dialog.querySelector("#portico-wf-drawer-instance-link");
    const bodyEl = dialog.querySelector("#portico-wf-drawer-body");

    if (badgesEl) {
      badgesEl.innerHTML = `<span class="pill pill-primary">Reassign Task</span><span class="pill mono">v${escapeHtml(expectedVersion)}</span>`;
    }
    if (titleEl) titleEl.textContent = taskTitle ? `Reassign: ${taskTitle}` : `Reassign Task ${taskId}`;
    if (subtitleEl) subtitleEl.textContent = `task: ${taskId} · expected version ${expectedVersion}`;
    if (instanceLink) instanceLink.hidden = true;

    const roleOptionsHtml = REASSIGN_ROLE_OPTIONS.map(
      (opt) => `<option value="${escapeHtml(opt.value)}">${escapeHtml(opt.label)}</option>`,
    ).join("");

    if (bodyEl) {
      bodyEl.innerHTML = `<form id="portico-wf-reassign-form" class="portico-wf-start-form w-stack" novalidate>
        <fieldset class="portico-wf-field-group portico-wf-reassign-fieldset">
          <legend><strong>Reassignment Target Type</strong></legend>
          <div class="portico-wf-reassign-toggle" role="radiogroup" aria-label="Reassignment Target Type">
            <label class="portico-wf-radio-pill">
              <input type="radio" name="target_type" value="role" checked />
              <span>Role</span>
            </label>
            <label class="portico-wf-radio-pill">
              <input type="radio" name="target_type" value="user" />
              <span>User</span>
            </label>
          </div>
        </fieldset>

        <div id="portico-wf-reassign-role-group" class="portico-wf-field-group">
          <div class="portico-wf-field-head">
            <div class="portico-wf-field-label-group">
              <label for="portico-wf-reassign-role"><strong>Target Role</strong></label>
              <span class="pill pill-warning">Required</span>
            </div>
          </div>
          <select id="portico-wf-reassign-role" name="target_role" class="portico-wf-control" required>
            ${roleOptionsHtml}
          </select>
        </div>

        <div id="portico-wf-reassign-user-group" class="portico-wf-field-group" hidden>
          <div class="portico-wf-field-head">
            <div class="portico-wf-field-label-group">
              <label for="portico-wf-reassign-user"><strong>Target User</strong></label>
              <span class="pill pill-warning">Required</span>
            </div>
          </div>
          <small class="text-muted">Enter the target principal identifier (Separation of Duties still applies).</small>
          <input id="portico-wf-reassign-user" name="target_user" type="text" class="portico-wf-control" placeholder="Enter target user identifier..." />
        </div>

        <div class="portico-wf-field-group">
          <div class="portico-wf-field-head">
            <div class="portico-wf-field-label-group">
              <label for="portico-wf-reassign-reason"><strong>Reason</strong></label>
              <span class="pill pill-warning">Required</span>
            </div>
          </div>
          <small class="text-muted">Recorded in the append-only workflow event log and audit ledger (minimum 3 characters).</small>
          <textarea id="portico-wf-reassign-reason" name="reason" rows="3" minlength="3" required class="portico-wf-control portico-wf-control-textarea" placeholder="Explain why this task is being reassigned..."></textarea>
        </div>

        <div id="portico-wf-reassign-errors" class="portico-denied-note" role="alert" hidden></div>

        <div class="w-inline portico-wf-start-actions">
          <button type="submit" class="btn btn-primary" data-wf-reassign-submit="true">Confirm Reassignment</button>
          <button type="button" class="btn" data-wf-drawer-close="true">Cancel</button>
        </div>
      </form>`;

      const formEl = bodyEl.querySelector("#portico-wf-reassign-form");
      const roleGroup = bodyEl.querySelector("#portico-wf-reassign-role-group");
      const userGroup = bodyEl.querySelector("#portico-wf-reassign-user-group");
      const roleSelect = bodyEl.querySelector("#portico-wf-reassign-role");
      const userInput = bodyEl.querySelector("#portico-wf-reassign-user");
      const reasonInput = bodyEl.querySelector("#portico-wf-reassign-reason");
      const errBox = bodyEl.querySelector("#portico-wf-reassign-errors");
      const submitBtn = bodyEl.querySelector("[data-wf-reassign-submit]");

      const syncTargetMode = () => {
        const selected = formEl?.querySelector('input[name="target_type"]:checked')?.value || "role";
        const isUser = selected === "user";
        if (roleGroup) roleGroup.hidden = isUser;
        if (userGroup) userGroup.hidden = !isUser;
        if (roleSelect) roleSelect.required = !isUser;
        if (userInput) userInput.required = isUser;
      };

      formEl?.querySelectorAll('input[name="target_type"]').forEach((radio) => {
        radio.addEventListener("change", syncTargetMode);
      });
      syncTargetMode();

      formEl?.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const mode = formEl.querySelector('input[name="target_type"]:checked')?.value || "role";
        const targetRole = String(roleSelect?.value || "").trim();
        const targetUser = String(userInput?.value || "").trim();
        const reason = String(reasonInput?.value || "").trim();

        const validationErrors = [];
        if (mode === "role" && !targetRole) {
          validationErrors.push("Select a target role.");
        }
        if (mode === "user" && !targetUser) {
          validationErrors.push("Enter a target user identifier.");
        }
        if (reason.length < 3) {
          validationErrors.push("Reason must be at least 3 characters.");
        }
        if (validationErrors.length > 0) {
          if (errBox) {
            errBox.textContent = validationErrors.join(" ");
            errBox.hidden = false;
          }
          setDrawerAnnouncement(validationErrors[0]);
          return;
        }

        if (errBox) errBox.hidden = true;
        if (submitBtn) submitBtn.disabled = true;

        try {
          const qs = buildWorkflowApiQuery(principal, config);
          const payload = {
            reason,
            expected_version: expectedVersion,
          };
          if (mode === "user") {
            payload.target_user = targetUser;
          } else {
            payload.target_role = targetRole;
          }
          const res = await fetch(
            `/api/workflows/tasks/${encodeURIComponent(taskId)}/reassign${qs}`,
            {
              method: "POST",
              headers: buildWorkflowApiHeaders(config, { "Content-Type": "application/json" }),
              body: JSON.stringify(payload),
            },
          );
          const data = await res.json().catch(() => null);
          if (!res.ok) {
            let errMsg = data?.error || data?.message || `Reassignment failed (HTTP ${res.status})`;
            if (res.status === 403 && !/sod|separation|forbid|denied/i.test(errMsg)) {
              errMsg = `Forbidden (403 / SoD policy): ${errMsg}`;
            } else if (res.status === 409 && !/conflict|version/i.test(errMsg)) {
              errMsg = `Version conflict (409): ${errMsg}. Refresh and retry.`;
            } else if (res.status === 422 && !/invalid|valid/i.test(errMsg)) {
              errMsg = `Validation error (422): ${errMsg}`;
            }
            if (errBox) {
              errBox.textContent = errMsg;
              errBox.hidden = false;
            }
            setDrawerAnnouncement(errMsg);
            return;
          }
          closeDrawerDialog();
          showToast(data?.message || `Reassigned task ${taskId}`);
          window.dispatchEvent(
            new CustomEvent("portico.event.v1.workflow_updated", {
              detail: { action: "reassigned", task_id: taskId, actor: principal, source: "local" },
            }),
          );
          setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_SHORT_MS);
        } catch (err) {
          const msg = `Failed to reassign task ${taskId}: ${String(err?.message ?? err)}`;
          if (errBox) {
            errBox.textContent = msg;
            errBox.hidden = false;
          }
          setDrawerAnnouncement(msg);
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }

    openDrawerDialog(dialog, triggerBtn);
    setDrawerAnnouncement(`Reassign form opened for task ${taskId}`);
  };

  let highlightResetTimer = null;
  const focusTaskForSvgStep = (stepId) => {
    const cleanStep = String(stepId || "").trim();
    if (!cleanStep) return;
    const taskList = document.querySelector(".portico-wf-task-list");
    let matchingRow = taskList?.querySelector(
      `.portico-wf-task-row[data-step-id="${CSS.escape(cleanStep)}"]`,
    );
    if (!matchingRow && taskList) {
      matchingRow = Array.from(taskList.querySelectorAll(".portico-wf-task-row")).find((row) =>
        Array.from(row.querySelectorAll("code")).some((c) => c.textContent?.trim() === cleanStep),
      );
    }
    if (matchingRow) {
      document.querySelectorAll(".portico-wf-task-row.is-highlighted").forEach((el) => {
        el.classList.remove("is-highlighted");
      });
      matchingRow.scrollIntoView({ behavior: "smooth", block: "center" });
      matchingRow.classList.add("is-highlighted");
      if (highlightResetTimer) clearTimeout(highlightResetTimer);
      highlightResetTimer = setTimeout(() => {
        matchingRow.classList.remove("is-highlighted");
        highlightResetTimer = null;
      }, 2200);
      return;
    }
    showToast(`Step "${cleanStep}" has no human task row`);
  };

  // Delegated click handler covering all Persona & Workflow controls.
  document.addEventListener("click", async (ev) => {
    const target = ev.target;
    if (!(target instanceof Element)) return;

    // 0. Open target <details> disclosure automatically when clicking an in-page #hash link
    const hashLink = target.closest('a[href^="#"]');
    if (hashLink) {
      const targetId = (hashLink.getAttribute("href") || "").slice(1);
      if (targetId) {
        const dest = document.getElementById(targetId);
        if (dest instanceof HTMLDetailsElement && !dest.open) {
          dest.open = true;
        }
      }
    }

    // 1. Persona View Switcher
    const personaBtn = target.closest("[data-persona-switch]");
    if (personaBtn) {
      const persona = (personaBtn.getAttribute("data-persona-switch") || "").trim();
      if (!persona) return;
      const principal = getActivePrincipal(config, personaBtn);
      const nextHref = buildPortalHref(`/home/${encodeURIComponent(persona)}`, principal);

      if (!isReadOnlySession()) {
        const stored = parseJsonSafe(
          (() => {
            try {
              return localStorage.getItem(PREFS_KEY);
            } catch {
              return null;
            }
          })(),
          {},
        );
        const nextPrefs = { ...stored, preferred_persona: persona };
        try {
          localStorage.setItem(PREFS_KEY, JSON.stringify(nextPrefs));
        } catch {
          /* ignore storage quota error */
        }
        const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
        const putPromise = fetch(`/api/user/preferences${qs}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(nextPrefs),
          keepalive: true,
        }).catch(() => null);
        await Promise.race([
          putPromise,
          new Promise((resolve) => setTimeout(resolve, PREF_SAVE_RACE_TIMEOUT_MS)),
        ]);
      }

      window.location.href = nextHref;
      return;
    }

    // 2. Persona Home Inbox & Workflow Console Filtering are powered by pure-Roc `WorkflowViews.roc`
    // (`GET /api/workflows/fragments/inbox` and `GET /api/workflows/fragments/instances`) via
    // `@portico/hypermedia` keyed DOM morphing.

    // 3. Open Workflow Task Drawer
    const openTaskBtn = target.closest("[data-open-workflow-task]");
    if (openTaskBtn) {
      const taskId = (openTaskBtn.getAttribute("data-open-workflow-task") || "").trim();
      if (taskId) {
        await openTaskDrawer(taskId, openTaskBtn);
      }
      return;
    }

    // 4. Claim Workflow Task
    const claimBtn = target.closest("[data-claim-workflow-task]");
    if (claimBtn) {
      const taskId = (claimBtn.getAttribute("data-claim-workflow-task") || "").trim();
      if (!taskId) return;
      if (isReadOnlySession()) {
        showToast("Read-only impersonation: claiming tasks is blocked");
        return;
      }
      const principal = getActivePrincipal(config, claimBtn);
      const prevDisabled = claimBtn.disabled;
      claimBtn.disabled = true;
      try {
        const qs = buildWorkflowApiQuery(principal, config);
        const res = await fetch(
          `/api/workflows/tasks/${encodeURIComponent(taskId)}/claim${qs}`,
          {
            method: "POST",
            headers: buildWorkflowApiHeaders(config, { "Content-Type": "application/json" }),
            body: "{}",
          },
        );
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          showToast(data?.error || data?.message || `Failed to claim task ${taskId}`);
          claimBtn.disabled = prevDisabled;
          return;
        }
        showToast(data?.message || `Claimed task ${taskId}`);
        window.dispatchEvent(
          new CustomEvent("portico.event.v1.workflow_updated", {
            detail: { action: "claimed", task_id: taskId, actor: principal, source: "local" },
          }),
        );
        setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_MEDIUM_MS);
      } catch (err) {
        showToast(`Failed to claim task ${taskId}: ${String(err?.message ?? err)}`);
        claimBtn.disabled = prevDisabled;
      }
      return;
    }

    // 4b. Reassign Workflow Task
    const reassignBtn = target.closest("[data-reassign-workflow-task]");
    if (reassignBtn) {
      const taskId = (reassignBtn.getAttribute("data-reassign-workflow-task") || "").trim();
      if (taskId) {
        const taskTitle = reassignBtn.getAttribute("data-task-title") || "";
        const instVersion = reassignBtn.getAttribute("data-instance-version") || "1";
        openReassignTaskDrawer(taskId, taskTitle, instVersion, reassignBtn);
      }
      return;
    }

    // 4c. Click Interactive Macro SVG Child Sub-Workflow Pill -> Jump Directly to Child Detail
    const svgChildPill = target.closest(".portico-wf-svg-child-pill[data-wf-child-href]");
    if (svgChildPill) {
      const childHref = (svgChildPill.getAttribute("data-wf-child-href") || "").trim();
      if (childHref.startsWith("/")) {
        window.location.href = childHref;
      }
      return;
    }

    // 4d. Click Interactive SVG DAG Node -> Scroll & Highlight Matching Task Row
    const svgDagNode = target.closest(".portico-wf-svg-node[data-svg-step-id]");
    if (svgDagNode) {
      const stepId = svgDagNode.getAttribute("data-svg-step-id") || "";
      focusTaskForSvgStep(stepId);
      return;
    }

    // 5. Start New Workflow
    const startBtn = target.closest("[data-start-workflow]");
    if (startBtn) {
      const defId = (startBtn.getAttribute("data-start-workflow") || "").trim();
      if (defId) {
        await openStartWorkflowDrawer(defId, startBtn);
      }
      return;
    }

    // 6. Governor/Dev SLA Timer Tick
    const tickBtn = target.closest("[data-workflow-timer-tick]");
    if (tickBtn) {
      if (isReadOnlySession()) {
        showToast("Read-only impersonation: timer tick is blocked");
        return;
      }
      const principal = getActivePrincipal(config, tickBtn);
      const rawAdvance = Number(tickBtn.getAttribute("data-advance-secs") || 0);
      const advanceSecs = Number.isFinite(rawAdvance) ? rawAdvance : 0;
      const prevDisabled = tickBtn.disabled;
      tickBtn.disabled = true;
      try {
        const qs = buildWorkflowApiQuery(principal, config);
        const res = await fetch(`/api/workflows/timers/tick${qs}`, {
          method: "POST",
          headers: buildWorkflowApiHeaders(config, { "Content-Type": "application/json" }),
          body: JSON.stringify({ advance_secs: advanceSecs }),
        });
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          showToast(data?.error || data?.message || `Timer tick failed (HTTP ${res.status})`);
          tickBtn.disabled = prevDisabled;
          return;
        }
        const escalated = Number(data?.escalations ?? data?.escalated ?? 0);
        const expired = Number(data?.expirations ?? data?.expired ?? 0);
        const firedTotal = Number(
          data?.fired ?? data?.fired_count ?? escalated + expired + Number(data?.reminders ?? 0),
        );
        const summary =
          data?.message ||
          (firedTotal > 0
            ? `SLA timers ticked: ${escalated} escalated, ${expired} expired (${firedTotal} fired)`
            : "SLA timers ticked: no due timers");
        showToast(summary);
        setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_LONG_MS);
      } catch (err) {
        showToast(`Timer tick failed: ${String(err?.message ?? err)}`);
        tickBtn.disabled = prevDisabled;
      }
      return;
    }

    // 6b. Cancel Active Workflow Instance (initiator or governor)
    const cancelInstBtn = target.closest("[data-cancel-workflow-instance]");
    if (cancelInstBtn) {
      const instanceId = (cancelInstBtn.getAttribute("data-cancel-workflow-instance") || "").trim();
      if (!instanceId) return;
      if (isReadOnlySession()) {
        showToast("Read-only impersonation: cancelling workflows is blocked");
        return;
      }
      const principal = getActivePrincipal(config, cancelInstBtn);
      const prevDisabled = cancelInstBtn.disabled;
      cancelInstBtn.disabled = true;
      try {
        const qs = buildWorkflowApiQuery(principal, config);
        const res = await fetch(
          `/api/workflows/instances/${encodeURIComponent(instanceId)}/cancel${qs}`,
          {
            method: "POST",
            headers: buildWorkflowApiHeaders(config, { "Content-Type": "application/json" }),
            body: JSON.stringify({ reason: `Cancelled via Workflows Console by ${principal}` }),
          },
        );
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          showToast(data?.error || data?.message || `Failed to cancel workflow ${instanceId}`);
          cancelInstBtn.disabled = prevDisabled;
          return;
        }
        showToast(`Cancelled workflow ${instanceId}`);
        window.dispatchEvent(
          new CustomEvent("portico.event.v1.workflow_updated", {
            detail: { action: "cancelled", instance_id: instanceId, actor: principal, source: "local" },
          }),
        );
        setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_SHORT_MS);
      } catch (err) {
        showToast(`Failed to cancel workflow ${instanceId}: ${String(err?.message ?? err)}`);
        cancelInstBtn.disabled = prevDisabled;
      }
      return;
    }

    // 7. Customize Persona Home in the user's Home → Workspace tab
    const cloneBtn = target.closest("[data-clone-persona-workspace]");
    if (cloneBtn) {
      if (isReadOnlySession()) {
        showToast("Read-only impersonation: customizing workspace is blocked");
        return;
      }
      const principal = getActivePrincipal(config, cloneBtn);
      const rawTiles = cloneBtn.getAttribute("data-tiles") || "[]";
      const parsedTiles = parseJsonSafe(rawTiles, []);
      const tiles = Array.isArray(parsedTiles) ? parsedTiles : [];

      const prevDisabled = cloneBtn.disabled;
      cloneBtn.disabled = true;
      try {
        const qs = buildApiQuery(config, {}, cloneBtn);
        const res = await fetch(`/api/home/tabs/workspace/pin${qs}`, {
          method: "POST",
          headers: buildApiHeaders(config, { "Content-Type": "application/json" }),
          body: JSON.stringify({ tiles }),
        });
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          showToast(
            data?.error || data?.message || `Unable to add portlets to Workspace tab (HTTP ${res.status})`,
          );
          cloneBtn.disabled = prevDisabled;
          return;
        }
        showToast("Added portlets to Home → Workspace tab — opening…");
        window.location.href =
          data?.home_tab_href ||
          buildPortalHref("/home", principal, {
            tab: "workspace",
          });
      } catch (err) {
        showToast(`Unable to add portlets to Workspace tab: ${String(err?.message ?? err)}`);
        cloneBtn.disabled = prevDisabled;
      }
    }
  });

  // Keyboard activation (Enter / Space) on interactive SVG DAG child pills & nodes.
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const target = ev.target;
    if (!(target instanceof Element)) return;
    const svgChildPill = target.closest(".portico-wf-svg-child-pill[data-wf-child-href]");
    if (svgChildPill) {
      ev.preventDefault();
      const childHref = (svgChildPill.getAttribute("data-wf-child-href") || "").trim();
      if (childHref.startsWith("/")) {
        window.location.href = childHref;
      }
      return;
    }
    const svgDagNode = target.closest(".portico-wf-svg-node[data-svg-step-id]");
    if (!svgDagNode) return;
    ev.preventDefault();
    const stepId = svgDagNode.getAttribute("data-svg-step-id") || "";
    focusTaskForSvgStep(stepId);
  });

  // Real-time multi-tab SSE / BroadcastChannel workflow_updated listener.
  let sseRefreshTimer = null;
  window.addEventListener("portico.event.v1.workflow_updated", (ev) => {
    const detail = parseJsonSafe(ev.detail, ev.detail || {}) || {};
    const eventTenant = typeof detail.tenant_id === "string" ? detail.tenant_id.trim() : "";
    const activeTenant = getActiveTenant(config);
    if (eventTenant && eventTenant !== activeTenant) {
      return;
    }

    const openCount =
      typeof detail.open_tasks_count === "number"
        ? detail.open_tasks_count
        : typeof detail.open_tasks === "number"
          ? detail.open_tasks
          : typeof detail.open_task_count === "number"
            ? detail.open_task_count
            : null;
    if (openCount !== null) {
      document
        .querySelectorAll(
          '[data-workflow-open-count], [data-nav-id="workflows"] .portico-nav-badge, [data-nav-id="workflows"] .side-nav-badge',
        )
        .forEach((el) => {
          el.textContent = String(openCount);
        });
    }

    if (detail.source === "local") {
      return;
    }

    showToast(formatWorkflowUpdateToast(detail));

    const pathname = typeof window !== "undefined" ? window.location?.pathname || "" : "";
    const dialog = document.getElementById(WORKFLOW_DRAWER_ID);
    if (isWorkflowSyncPath(pathname) && !dialog?.open) {
      if (sseRefreshTimer) clearTimeout(sseRefreshTimer);
      sseRefreshTimer = setTimeout(() => {
        sseRefreshTimer = null;
        const currentDialog = document.getElementById(WORKFLOW_DRAWER_ID);
        if (!currentDialog?.open) {
          void refreshMainFragment();
        }
      }, 1200);
    }
  });

  // Global listener for `<portico-workflow-form>` submission completion.
  const handledSubmits = new WeakSet();
  const handleTaskSubmitted = (ev) => {
    if (handledSubmits.has(ev)) return;
    handledSubmits.add(ev);
    const detail = parseJsonSafe(ev.detail, ev.detail || {}) || {};
    closeDrawerDialog();
    const taskId = detail.task_id || "";
    const outcome = detail.outcome || "submitted";
    const msg =
      detail.message ||
      (taskId ? `Submitted workflow task ${taskId} (${outcome})` : `Workflow task ${outcome}`);
    showToast(msg);
    window.dispatchEvent(
      new CustomEvent("portico.event.v1.workflow_updated", {
        detail: { action: "submitted", task_id: taskId, outcome, actor: principal, source: "local" },
      }),
    );
    setTimeout(() => void refreshMainFragment(), WORKFLOW_RELOAD_LONG_MS);
  };
  window.addEventListener("portico.event.v1.workflow_task_submitted", handleTaskSubmitted);

  // Pure-Roc <portico-workflow-form mode="endpoint"> Golden Source promotion completion listener.
  window.addEventListener("portico.event.v1.domain_promoted", (ev) => {
    let data = ev.detail;
    if (typeof data === "string") {
      try {
        data = JSON.parse(data);
      } catch (_) {
        data = null;
      }
    }
    if (!data?.ok) return;
    const msg =
      data.message ||
      `Promoted ${data.curation?.target_id || "asset"} as ${data.curation?.badge || "Golden Source"}`;
    showToast(msg);
    window.dispatchEvent(new CustomEvent("portico.event.v1.domains_updated", { detail: data }));
    if (window.location?.pathname?.startsWith("/domains")) {
      refreshMainFragment();
    }
  });

  // Delegated Cards | List view toggle for Domain and Sub-Domain health rollups (default: Cards).
  document.addEventListener("click", async (ev) => {
    const viewBtn = ev.target?.closest?.("[data-rollup-view-btn]");
    if (viewBtn) {
      const mode = viewBtn.getAttribute("data-rollup-view-btn") === "list" ? "list" : "cards";
      const container = viewBtn.closest("[data-rollup-container]");
      if (!container) return;
      container.querySelectorAll("[data-rollup-view-btn]").forEach((btn) => {
        const active = btn.getAttribute("data-rollup-view-btn") === mode;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-pressed", String(active));
      });
      container.querySelectorAll("[data-rollup-panel]").forEach((panel) => {
        const panelMode = panel.getAttribute("data-rollup-panel");
        panel.hidden = panelMode !== mode;
      });
      return;
    }

    const unpromoteBtn = ev.target?.closest?.("[data-domain-unpromote-url]");
    if (unpromoteBtn) {
      if (isReadOnlySession()) {
        showToast("Read-only impersonation: removing promoted Golden Sources is blocked");
        return;
      }
      const url = unpromoteBtn.getAttribute("data-domain-unpromote-url") || "";
      const label = unpromoteBtn.getAttribute("data-curation-label") || "Golden Source";
      if (!url) return;
      unpromoteBtn.disabled = true;
      try {
        const resp = await fetch(url, {
          method: "DELETE",
          headers: buildApiHeaders(config, { Accept: "application/json" }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || data.ok === false) {
          showToast(data.error || `Unable to remove ${label} (HTTP ${resp.status})`);
          unpromoteBtn.disabled = false;
          return;
        }
        showToast(`Removed ${label} from Promoted Golden Sources`);
        await refreshMainFragment();
      } catch (err) {
        showToast(`Unable to remove ${label}: ${String(err?.message || err)}`);
        unpromoteBtn.disabled = false;
      }
    }
  });

  // Interactive ADT Form Schema Playground on /workflows (dry-run preview; zero server mutations).
  const pgDetails = document.querySelector("[data-wf-schema-playground='true']");
  if (pgDetails) {
    const schemaInput = document.getElementById("wf-pg-schema-input");
    const renderBtn = document.getElementById("wf-pg-render-btn");
    const formatBtn = document.getElementById("wf-pg-format-btn");
    const statusPill = document.getElementById("wf-pg-status");
    const previewHost = document.getElementById("wf-pg-preview-host");
    const payloadOut = document.getElementById("wf-pg-payload-out");

    const PG_PRESETS = {
      sla_cert: {
        id: "playground_sla_cert",
        title: "Domain SLA Certification (Preview)",
        description: "Hierarchical TaxonomyScope cascading into CertificationPeriod and live CertificationScope.",
        fields: [
          { key: "domain_scope", label: "Domain or Sub-Domain", kind: "taxonomy_scope", required: true, select_level: "DomainOrSubDomain" },
          { key: "period", label: "Certification Period", kind: "certification_period", required: true, min_year: 2024, max_year: 2030, default_current: true },
          { key: "sla_scope", label: "Datasets & SLAs in Scope", kind: "sla_scope", required: true, source_scope_field: "domain_scope", allow_notes: true },
        ],
      },
      schema_diff: {
        id: "playground_schema_diff",
        title: "Schema & Classification Review (Preview)",
        description: "Cascading AssetRef -> SchemaTarget plus DataClassification SoD impact and BoundedMeasure.",
        fields: [
          { key: "dataset", label: "Target Dataset", kind: "entity_ref", required: true, allowed_kinds: ["dataset"] },
          { key: "column_name", label: "Physical Column", kind: "schema_target", required: true, parent_entity_field: "dataset", allowed_kinds: ["column"], allow_custom: true },
          { key: "classification", label: "Classification Tier", kind: "classification", required: true, allowed_tiers: ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"], show_sod_impact: true },
          { key: "ttl_days", label: "Retention / Grant Duration", kind: "bounded_measure", required: true, measure_kind: "duration_days", min: 1, max: 365, presets: [7, 30, 90] },
        ],
      },
      sla_semver: {
        id: "playground_sla_semver",
        title: "SLA Weakening, SemVer & Partition Key (Preview)",
        description: "Pure-Roc SLA weakening detection, SemVer bump buttons, and PartitionKey calendar presets.",
        fields: [
          { key: "sla_property", label: "SLA Property", kind: "single_select", required: true, options: [{ value: "freshness", label: "Freshness" }, { value: "completeness", label: "Completeness" }] },
          { key: "current_sla", label: "Current SLA", kind: "sla_target", required: true },
          { key: "proposed_sla", label: "Proposed SLA", kind: "sla_target", required: true, property_field: "sla_property", compare_against_field: "current_sla", sync_weakened_field: "weakened" },
          { key: "weakened", label: "Weakens SLA?", kind: "boolean", true_label: "Yes (Triggers Owner + Steward Approval)", false_label: "No (Maintains or Tightens)" },
          { key: "version", label: "Target Contract Version", kind: "semver", required: true },
          { key: "partition", label: "Affected Partition", kind: "partition_key", required: true, granularity: "iso_date" },
        ],
      },
      agent_obo: {
        id: "playground_agent_obo",
        title: "AI Agent OBO Delegation & Slice Scope (Preview)",
        description: "Live DelegationRef hydration with Cedar ActionScopes and SliceRef.",
        fields: [
          { key: "delegation", label: "Active OBO Delegation", kind: "delegation_ref", required: true },
          { key: "allowed_actions", label: "Permitted Cedar Actions", kind: "action_scopes", required: true },
          { key: "target_slice", label: "Target Portal Slice", kind: "slice_ref", required: true },
        ],
      },
    };

    const renderPlaygroundPreview = async (rawJson) => {
      if (!previewHost || !statusPill) return;
      let parsed = null;
      try {
        parsed = JSON.parse(rawJson);
      } catch (err) {
        statusPill.textContent = "Invalid JSON";
        statusPill.className = "pill pill-danger mono";
        if (payloadOut) payloadOut.textContent = `JSON syntax error: ${err?.message || err}`;
        return;
      }
      const fieldCount = Array.isArray(parsed?.fields) ? parsed.fields.length : 0;
      statusPill.textContent = `${fieldCount} field(s)`;
      statusPill.className = "pill pill-success mono";
      await ensureWorkflowFormComponentLoaded();
      const formEl = document.createElement("portico-workflow-form");
      formEl.setAttribute("mode", "preview");
      formEl.setAttribute("principal", getActivePrincipal());
      formEl.setAttribute("submit-label", "Validate & Inspect JSON");
      formEl.setAttribute("success-event", "portico.event.v1.form_preview_validated");
      formEl.setAttribute("schema-json", JSON.stringify(parsed));
      formEl.setAttribute("initial-values-json", "{}");
      previewHost.replaceChildren(formEl);
    };

    const loadPreset = (presetKey) => {
      const preset = PG_PRESETS[presetKey] || PG_PRESETS.sla_cert;
      const pretty = JSON.stringify(preset, null, 2);
      if (schemaInput) schemaInput.value = pretty;
      renderPlaygroundPreview(pretty);
    };

    pgDetails.addEventListener("toggle", () => {
      if (pgDetails.open && schemaInput && !schemaInput.value.trim()) {
        loadPreset("sla_cert");
      }
    });
    for (const btn of pgDetails.querySelectorAll("[data-wf-pg-preset]")) {
      btn.addEventListener("click", () => loadPreset(btn.dataset.wfPgPreset || "sla_cert"));
    }
    renderBtn?.addEventListener("click", () => {
      if (schemaInput) renderPlaygroundPreview(schemaInput.value);
    });
    formatBtn?.addEventListener("click", () => {
      if (!schemaInput) return;
      try {
        schemaInput.value = JSON.stringify(JSON.parse(schemaInput.value), null, 2);
      } catch (_) {}
    });
    previewHost?.addEventListener("portico.event.v1.form_preview_validated", (ev) => {
      if (!payloadOut) return;
      let detail = ev.detail;
      if (typeof detail === "string") {
        try {
          detail = JSON.parse(detail);
        } catch (_) {}
      }
      payloadOut.textContent =
        typeof detail === "string" ? detail : JSON.stringify(detail, null, 2);
    });
  }

  // Delegated capability-enforced Golden Source promotion form submit on Domain/Sub-Domain hubs.
  document.addEventListener("submit", async (ev) => {
    const form = ev.target?.closest?.("form[data-domain-promote-form='true']");
    if (!form) return;
    ev.preventDefault();
    const apiUrl = form.dataset.apiUrl || "";
    const rawTarget = form.querySelector("[name='target']")?.value || "";
    const sepIdx = rawTarget.indexOf("|");
    const targetKind = sepIdx > 0 ? rawTarget.slice(0, sepIdx) : "dataset";
    const targetId = sepIdx > 0 ? rawTarget.slice(sepIdx + 1) : rawTarget;
    const badge = form.querySelector("[name='badge']")?.value || "Golden Source";
    const rationale = form.querySelector("[name='rationale']")?.value || "";
    const subDomainId = form.dataset.subDomainId || "";
    if (!apiUrl || !targetId) return;
    try {
      const resp = await fetch(apiUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          target_kind: targetKind,
          target_id: targetId,
          sub_domain_id: subDomainId || null,
          badge,
          rationale,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || data.ok === false) {
        showToast(data.error || `Promotion denied (HTTP ${resp.status})`);
        return;
      }
      showToast(`Promoted ${targetId} as ${badge}`);
      window.dispatchEvent(new CustomEvent("portico.event.v1.domains_updated", { detail: data }));
    } catch (err) {
      showToast(`Promotion request failed: ${err?.message || err}`);
    }
  });
}
