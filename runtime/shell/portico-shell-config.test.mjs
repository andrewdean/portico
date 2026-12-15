import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_SHELL_CONFIG,
  escapeHtml,
  formatNotificationPushedToast,
  generateTraceparent,
  getActivePrincipal,
  handleNotificationPushedEvent,
  installW3cTraceparentFetchHook,
  normalizeGovernanceTelemetry,
  normalizeShellConfig,
  parseCopilotSseChunk,
  renderSafeMarkdown,
  readShellConfig,
  renderGovernanceContractsRowsHtml,
  resolveQuickPeekWidget,
  resolveTenantBadge,
  showToast,
} from "./portico-shell-core.js";
import {
  REASSIGN_ROLE_OPTIONS,
  applyWorkflowStartDefaults,
  buildStartFieldHtml,
  buildTaskActionsJson,
  formatCountdown,
  formatWorkflowUpdateToast,
  isWorkflowSyncPath,
  normalizeFormSchemaForWidget,
} from "./portico-shell-persona.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const stylesDir = path.resolve(__dirname, "../styles");

test("normalizeShellConfig returns brand-neutral defaults when omitted or invalid", () => {
  for (const input of [undefined, null, "", 42, []]) {
    const cfg = normalizeShellConfig(input);
    assert.equal(cfg.defaultPrincipal, "");
    assert.equal(cfg.defaultSymbol, "");
    assert.equal(cfg.defaultTenant, "production");
    assert.equal(cfg.defaultDelegationId, "");
    assert.deepEqual(cfg.quickPeekWidgetMap, {});
    assert.deepEqual(cfg.policyPresets, {});
    assert.deepEqual(cfg.mcpPresets, {});
    assert.deepEqual(cfg.tenants, {});
    assert.deepEqual(cfg.defaultWidgetEntries, []);
    assert.equal(cfg.workspaceLabels.default, "Default Workspace");
    assert.equal(cfg.devHarnessDefaults.symbol, "");
    assert.equal(cfg.devHarnessDefaults.slice, "");
    assert.equal(cfg.devHarnessDefaults.mcpTool, "");
    assert.equal(cfg.devHarnessDefaults.mcpArgs, "{}");
  }
  assert.equal(DEFAULT_SHELL_CONFIG.defaultPrincipal, "");
});

test("normalizeShellConfig normalizes all documented portal config fields", () => {
  const cfg = normalizeShellConfig({
    defaultPrincipal: "operator-1",
    defaultSymbol: "SYM1",
    defaultDelegationId: "del-agent-01",
    quickPeekWidgetMap: {
      "orders.live": "orders-grid",
      "orders.": "orders-fallback",
      "type:approval": "approval-card",
    },
    policyPresets: {
      "viewer-read": {
        principal: "viewer-1",
        action: "Action::Read",
        resource: "orders.live",
        slice_id: "orders",
        columns: ["id", "amount"],
        revoked: false,
      },
      draftSliceId: "orders",
      draftRemoveRuleRegex: '@id\\("orders-mask"\\)[\\s\\S]*?;\\s*',
    },
    mcpPresets: {
      "agent-list": {
        principal: "agent-1",
        tool: "orders.list",
        args: { limit: 10 },
        hitl: true,
      },
    },
    devHarnessDefaults: {
      symbol: "SYM2",
      slice: "orders",
      mcpTool: "orders.list",
      mcpArgs: { status: "open" },
    },
    tenants: {
      qa: { label: "QA ENV", badgeClass: "pill pill-warning mono" },
      partner: "PARTNER",
    },
    workspaceLabels: {
      default: "Operations Desk",
      triage: "Incident Triage",
    },
    defaultWidgetEntries: [
      "/static/gen/OrdersGrid.js",
      "https://evil.example/untrusted.js",
      "/static/gen/ApprovalCard.js",
    ],
  });

  assert.equal(cfg.defaultPrincipal, "operator-1");
  assert.equal(cfg.defaultSymbol, "SYM1");
  assert.equal(cfg.defaultDelegationId, "del-agent-01");
  assert.equal(cfg.draftSliceId, "orders");
  assert.equal(cfg.draftRemoveRuleRegex, '@id\\("orders-mask"\\)[\\s\\S]*?;\\s*');
  assert.equal(cfg.policyPresets["viewer-read"].columns, "id,amount");
  assert.equal(cfg.policyPresets["viewer-read"].slice_id, "orders");
  assert.equal("draftSliceId" in cfg.policyPresets, false);
  assert.equal(cfg.mcpPresets["agent-list"].args, '{"limit":10}');
  assert.equal(cfg.mcpPresets["agent-list"].hitl, true);
  assert.equal(cfg.devHarnessDefaults.symbol, "SYM2");
  assert.equal(cfg.devHarnessDefaults.mcpArgs, '{"status":"open"}');
  assert.deepEqual(cfg.tenants.qa, { label: "QA ENV", badgeClass: "pill pill-warning mono" });
  assert.deepEqual(cfg.tenants.partner, { label: "PARTNER", badgeClass: "pill pill-info mono" });
  assert.equal(cfg.workspaceLabels.default, "Operations Desk");
  assert.equal(cfg.workspaceLabels.triage, "Incident Triage");
  assert.deepEqual(cfg.defaultWidgetEntries, [
    "/static/gen/OrdersGrid.js",
    "/static/gen/ApprovalCard.js",
  ]);
});

test("readShellConfig parses #portico-shell-config JSON and handles missing or invalid JSON", () => {
  const emptyDoc = { getElementById: () => null };
  assert.equal(readShellConfig(emptyDoc).defaultPrincipal, "");

  const badDoc = { getElementById: () => ({ textContent: "{not valid json" }) };
  assert.equal(readShellConfig(badDoc).defaultTenant, "production");

  const validDoc = {
    getElementById: (id) =>
      id === "portico-shell-config"
        ? {
            textContent: JSON.stringify({
              defaultPrincipal: "user-a",
              defaultSymbol: "UNIT",
              demoMode: true,
              tenants: { staging: { label: "STAGING", badgeClass: "pill pill-warning mono" } },
            }),
          }
        : null,
  };
  const cfg = readShellConfig(validDoc);
  assert.equal(cfg.defaultPrincipal, "user-a");
  assert.equal(cfg.defaultSymbol, "UNIT");
  assert.equal(cfg.demoMode, true);
  assert.equal(readShellConfig(emptyDoc).demoMode, false);
  assert.equal(cfg.tenants.staging.label, "STAGING");
});

test("resolveQuickPeekWidget resolves explicit widget, exact id, longest prefix, entity type, and fallback", () => {
  const cfg = normalizeShellConfig({
    quickPeekWidgetMap: {
      "svc.": "svc-overview",
      "svc.metrics.": "svc-metrics",
      "svc.metrics.cpu": "cpu-chart",
      "type:ticket": "ticket-card",
    },
    quickPeekDefaultWidget: "generic-stream",
  });

  assert.equal(resolveQuickPeekWidget({ pin_widget_id: "explicit-w", id: "svc.metrics.cpu" }, cfg), "explicit-w");
  assert.equal(resolveQuickPeekWidget({ id: "svc.metrics.cpu" }, cfg), "cpu-chart");
  assert.equal(resolveQuickPeekWidget({ id: "svc.metrics.mem" }, cfg), "svc-metrics");
  assert.equal(resolveQuickPeekWidget({ id: "svc.other" }, cfg), "svc-overview");
  assert.equal(resolveQuickPeekWidget({ id: "unknown", entity_type: "ticket" }, cfg), "ticket-card");
  assert.equal(resolveQuickPeekWidget({ id: "unknown", entity_type: "dataset" }, cfg), "generic-stream");
});

test("resolveTenantBadge hides default tenant and formats configured or fallback badges", () => {
  const cfg = normalizeShellConfig({
    defaultTenant: "production",
    tenants: {
      qa: { label: "QA · ISOLATED", badgeClass: "pill pill-warning mono" },
    },
  });

  assert.equal(resolveTenantBadge("production", cfg).visible, false);
  assert.equal(resolveTenantBadge("", cfg).visible, false);
  assert.deepEqual(resolveTenantBadge("qa", cfg), {
    visible: true,
    label: "QA · ISOLATED",
    badgeClass: "pill pill-warning mono",
  });
  assert.deepEqual(resolveTenantBadge("partner-eu", cfg), {
    visible: true,
    label: "PARTNER-EU",
    badgeClass: "pill pill-info mono",
  });
});

test("generateTraceparent emits valid unique W3C Trace Context headers", () => {
  const re = /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/;
  const seen = new Set();
  for (let i = 0; i < 10; i++) {
    const tp = generateTraceparent();
    assert.match(tp, re);
    assert.equal(seen.has(tp), false);
    seen.add(tp);
  }
});

test("installW3cTraceparentFetchHook injects traceparent only for local /api/ and /mfe/ calls", () => {
  const calls = [];
  const fakeWin = {
    location: { origin: "https://portal.example" },
    fetch: (input, init) => {
      calls.push({ input, headers: new Headers(init?.headers) });
      return Promise.resolve({ ok: true });
    },
  };

  installW3cTraceparentFetchHook(fakeWin);
  installW3cTraceparentFetchHook(fakeWin); // idempotent

  fakeWin.fetch("/api/ops/summary");
  fakeWin.fetch("/mfe/sample/embed", { headers: { traceparent: "00-11111111111111111111111111111111-2222222222222222-01" } });
  fakeWin.fetch("https://external.example/api/ping");

  assert.equal(calls.length, 3);
  assert.match(calls[0].headers.get("traceparent"), /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
  assert.equal(
    calls[1].headers.get("traceparent"),
    "00-11111111111111111111111111111111-2222222222222222-01",
  );
  assert.equal(calls[2].headers.get("traceparent"), null);
});

test("showToast renders Undo button (#btn-toast-undo) and invokes callback on click", () => {
  const makeNode = (tag) => {
    const listeners = new Map();
    return {
      tagName: tag.toUpperCase(),
      id: "",
      type: "",
      className: "",
      textContent: "",
      hidden: true,
      children: [],
      replaceChildren() {
        this.children.length = 0;
      },
      appendChild(child) {
        this.children.push(child);
      },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      click() {
        listeners.get("click")?.();
      },
    };
  };

  const toastEl = makeNode("div");
  const mockDoc = {
    getElementById: (id) => (id === "portico-toast" ? toastEl : null),
    createElement: (tag) => makeNode(tag),
  };

  let undone = false;
  showToast("Removed tile", {
    doc: mockDoc,
    undoLabel: "Undo (5s)",
    durationMs: 5000,
    onUndo: () => {
      undone = true;
    },
  });

  assert.equal(toastEl.hidden, false);
  assert.equal(toastEl.children.length, 2);
  assert.equal(toastEl.children[0].textContent, "Removed tile");
  assert.equal(toastEl.children[1].id, "btn-toast-undo");
  assert.equal(toastEl.children[1].textContent, "Undo (5s)");

  toastEl.children[1].click();
  assert.equal(undone, true);
  assert.equal(toastEl.hidden, true);
});

test("escapeHtml and getActivePrincipal handle edge cases cleanly", () => {
  assert.equal(escapeHtml(`<script>"a"&'b'</script>`), "&lt;script&gt;&quot;a&quot;&amp;'b'&lt;/script&gt;");
  assert.equal(getActivePrincipal({ defaultPrincipal: "fallback" }, { dataset: { principal: "elem-user" } }), "elem-user");
  assert.equal(getActivePrincipal({ defaultPrincipal: "fallback" }, null), "fallback");
});

test("formatCountdown formats remaining, due-now, overdue, and missing SLA timestamps", () => {
  const now = 1_700_000_000;
  assert.equal(formatCountdown(null, now), "No SLA");
  assert.equal(formatCountdown(undefined, now), "No SLA");
  assert.equal(formatCountdown("", now), "No SLA");
  assert.equal(formatCountdown(0, now), "No SLA");
  assert.equal(formatCountdown(now, now), "Due now");
  assert.equal(formatCountdown(now + 45, now), "45s left");
  assert.equal(formatCountdown(now + 15 * 60, now), "15m left");
  assert.equal(formatCountdown(now + 2 * 3600 + 30 * 60, now), "2h 30m left");
  assert.equal(formatCountdown(now + 3 * 3600, now), "3h left");
  assert.equal(formatCountdown(now + 2 * 86400 + 5 * 3600, now), "2d 5h left");
  assert.equal(formatCountdown(now + 3 * 86400, now), "3d left");
  assert.equal(formatCountdown(now - 90, now), "Overdue by 1m");
  assert.equal(formatCountdown(now - (4 * 3600 + 12 * 60), now), "Overdue by 4h 12m");
  assert.equal(formatCountdown(now - 2 * 86400, now), "Overdue by 2d");
});

test("buildTaskActionsJson produces valid <portico-workflow-form> action specs", () => {
  assert.equal(buildTaskActionsJson(null), "[]");
  assert.equal(buildTaskActionsJson([]), "[]");

  const approvalSpecs = JSON.parse(
    buildTaskActionsJson(["approved", "rejected", "changes_requested", "approved"]),
  );
  assert.deepEqual(approvalSpecs, [
    { outcome: "approved", label: "Approve", style: "primary", requires_valid_form: true },
    { outcome: "rejected", label: "Reject", style: "danger", requires_valid_form: false },
    {
      outcome: "changes_requested",
      label: "Request Changes",
      style: "default",
      requires_valid_form: true,
    },
  ]);

  const customSpecs = JSON.parse(
    buildTaskActionsJson([
      "acknowledged",
      "completed",
      "peer_signoff",
      { outcome: "override", label: "Force Override", style: "danger", requires_valid_form: false },
    ]),
  );
  assert.deepEqual(customSpecs, [
    { outcome: "acknowledged", label: "Acknowledge", style: "primary", requires_valid_form: true },
    { outcome: "completed", label: "Complete Task", style: "primary", requires_valid_form: true },
    { outcome: "peer_signoff", label: "Peer Signoff", style: "default", requires_valid_form: true },
    {
      outcome: "override",
      label: "Force Override",
      style: "danger",
      requires_valid_form: false,
    },
  ]);
});

test("normalizeFormSchemaForWidget flattens nested portico-core field kinds and keeps flat schemas intact", () => {
  const nested = normalizeFormSchemaForWidget({
    id: "approval-v1",
    title: "Access Approval",
    description: "Review access request",
    fields: [
      {
        key: "tier",
        label: "Access Tier",
        required: true,
        kind: {
          type: "single_select",
          options: [
            { value: "read", label: "Read" },
            { value: "write", label: "Write" },
          ],
        },
      },
      {
        key: "notes",
        label: "Notes",
        required: false,
        kind: { type: "text", min_len: 5, max_len: 200, multiline: true },
      },
    ],
  });
  assert.equal(nested.id, "approval-v1");
  assert.equal(nested.fields.length, 2);
  assert.equal(nested.fields[0].kind, "single_select");
  assert.equal(nested.fields[0].options.length, 2);
  assert.equal(nested.fields[1].kind, "text");
  assert.equal(nested.fields[1].multiline, true);
  assert.equal(nested.fields[1].min_len, 5);

  const flat = normalizeFormSchemaForWidget(
    JSON.stringify({
      id: "flat-v1",
      title: "Flat",
      fields: [{ key: "ok", label: "Confirm", kind: "attestation", required: true, statement: "I confirm." }],
    }),
  );
  assert.equal(flat.fields[0].kind, "attestation");
  assert.equal(flat.fields[0].statement, "I confirm.");
});

test("applyWorkflowStartDefaults and buildStartFieldHtml pre-fill all start-form field kinds safely", () => {
  const normalized = normalizeFormSchemaForWidget({
    id: "access-req-v1",
    title: "Access Request",
    fields: [
      { key: "dataset", label: "Dataset", kind: { type: "text" }, required: true },
      { key: "justification", label: "Justification", kind: { type: "text", multiline: true } },
      { key: "ttl_days", label: "TTL Days", kind: { type: "integer", min: 1, max: 365 } },
      { key: "budget_limit", label: "Budget Limit", kind: { type: "decimal" } },
      {
        key: "classification",
        label: "Classification",
        kind: {
          type: "single_select",
          options: [
            { value: "PUBLIC", label: "Public" },
            { value: "CONFIDENTIAL", label: "Confidential" },
          ],
        },
      },
      {
        key: "scopes",
        label: "Scopes",
        kind: {
          type: "multi_select",
          options: [
            { value: "read", label: "Read" },
            { value: "export", label: "Export" },
            { value: "admin", label: "Admin" },
          ],
        },
      },
      { key: "urgent", label: "Urgent", kind: { type: "boolean", true_label: "Expedite" } },
      { key: "attested", label: "Policy Check", kind: { type: "attestation", statement: "I agree." } },
      { key: "context_env", label: "Target Env", kind: { type: "read_only_context" } },
      { key: "untouched", label: "Untouched", kind: { type: "text" }, default_value: "keep-me" },
    ],
  });

  // Invalid or non-object data-workflow-defaults values are safely ignored.
  for (const bad of [null, undefined, "", "{not json", "[]", "42", '"text"', ["a"]]) {
    const res = applyWorkflowStartDefaults(normalized.fields, bad);
    assert.equal(res.matchedCount, 0);
    assert.equal(res.fields.length, normalized.fields.length);
  }

  // Non-matching object keys do not trigger pre-filled state.
  const unmatched = applyWorkflowStartDefaults(
    normalized.fields,
    JSON.stringify({ unrelated_key: "ignored" }),
  );
  assert.equal(unmatched.matchedCount, 0);

  // Valid data-workflow-defaults JSON merges matching keys across all field kinds.
  const defaultsJson = JSON.stringify({
    dataset: "orders.live",
    justification: "Quarterly reconciliation",
    ttl_days: 30,
    budget_limit: 12.5,
    classification: "CONFIDENTIAL",
    scopes: ["read", "export"],
    urgent: true,
    attested: true,
    context_env: "production",
    ignored_extra: "unused",
  });
  const { fields, matchedCount } = applyWorkflowStartDefaults(normalized.fields, defaultsJson);
  assert.equal(matchedCount, 9);

  const byKey = Object.fromEntries(fields.map((f, idx) => [f.key, buildStartFieldHtml(f, idx)]));
  assert.match(byKey.dataset, /type="text"[^>]*value="orders\.live"/);
  assert.match(byKey.justification, /<textarea[^>]*>Quarterly reconciliation<\/textarea>/);
  assert.match(byKey.ttl_days, /type="number"[^>]*value="30"/);
  assert.match(byKey.budget_limit, /type="number"[^>]*value="12\.5"/);
  assert.match(byKey.classification, /<option value="CONFIDENTIAL" selected>Confidential<\/option>/);
  assert.doesNotMatch(byKey.classification, /<option value="PUBLIC" selected>/);
  assert.match(byKey.scopes, /value="read" checked/);
  assert.match(byKey.scopes, /value="export" checked/);
  assert.doesNotMatch(byKey.scopes, /value="admin" checked/);
  assert.match(byKey.urgent, /type="checkbox" checked/);
  assert.match(byKey.attested, /type="checkbox" checked/);
  assert.match(byKey.context_env, /class="pill pill-info mono">production<\/span>/);
  assert.match(byKey.untouched, /value="keep-me"/);
});

test("workflow SSE helpers format toasts, match sync routes, and expose standard reassignment roles", () => {
  assert.equal(isWorkflowSyncPath("/workflows"), true);
  assert.equal(isWorkflowSyncPath("/workflows/wf-123"), true);
  assert.equal(isWorkflowSyncPath("/home"), true);
  assert.equal(isWorkflowSyncPath("/home/owner"), true);
  assert.equal(isWorkflowSyncPath("/ops"), false);
  assert.equal(isWorkflowSyncPath("/audit"), false);
  assert.equal(isWorkflowSyncPath(""), false);

  assert.equal(
    formatWorkflowUpdateToast({ action: "submitted", actor: "operator-1" }),
    "Workflow updated: submitted by operator-1",
  );
  assert.equal(
    formatWorkflowUpdateToast({ action: "task_reassigned", actor: "reviewer-2" }),
    "Workflow updated: task reassigned by reviewer-2",
  );
  assert.equal(
    formatWorkflowUpdateToast({ action: "escalated", instance_id: "inst-42" }),
    "Workflow updated: escalated (inst-42)",
  );
  assert.equal(
    formatWorkflowUpdateToast({ message: "Custom server note" }),
    "Custom server note",
  );

  const roleValues = REASSIGN_ROLE_OPTIONS.map((r) => r.value);
  assert.deepEqual(roleValues, [
    "data_owner",
    "data_steward",
    "data_sme",
    "data_governor",
    "enterprise_data_governor",
    "product_creator",
    "data_consumer",
  ]);
});

test("static audit: runtime/shell/*.js contains ZERO hardcoded Caspian/trading domain literals", () => {
  const jsFiles = fs
    .readdirSync(__dirname)
    .filter((f) => f.endsWith(".js"))
    .sort();
  assert.equal(jsFiles.length, 8, `Expected 8 shell ES modules, found: ${jsFiles.join(", ")}`);

  const forbiddenPatterns = [
    { name: "caspian.trades", re: /caspian\.trades/i },
    { name: "caspian", re: /\bcaspian\b/i },
    { name: "trades_10m", re: /trades_10m/i },
    { name: "desk_brief", re: /desk_brief/i },
    { name: "execution_pulse", re: /execution_pulse/i },
    { name: "del-copilot-alice-01", re: /del-copilot-alice-01/i },
    { name: "alice", re: /\balice\b/i },
    { name: "bob", re: /\bbob\b/i },
    { name: "carol", re: /\bcarol\b/i },
    { name: "dave", re: /\bdave\b/i },
    { name: "AAPL", re: /\bAAPL\b/ },
    { name: "NVDA", re: /\bNVDA\b/ },
  ];

  for (const file of jsFiles) {
    const content = fs.readFileSync(path.join(__dirname, file), "utf8");
    for (const { name, re } of forbiddenPatterns) {
      assert.equal(
        re.test(content),
        false,
        `Found forbidden domain literal "${name}" in runtime/shell/${file}`,
      );
    }
    assert.equal(
      /\bonclick=/i.test(content),
      false,
      `Found inline onclick= handler in runtime/shell/${file}`,
    );
    assert.equal(
      /\bonerror=/i.test(content),
      false,
      `Found inline onerror= handler in runtime/shell/${file}`,
    );
  }

  // Verify SSE module wires `notification_pushed` across EventSource and BroadcastChannel.
  const sseMod = fs.readFileSync(path.join(__dirname, "portico-shell-sse.js"), "utf8");
  assert.match(sseMod, /addEventListener\(\s*["']notification_pushed["']/);
  assert.match(sseMod, /handleNotificationPushedEvent/);

  // Verify entry point exports postJson, bootstrapPortalShell, and auto-bootstrap guard.
  const entry = fs.readFileSync(path.join(__dirname, "portico-portal-shell.js"), "utf8");
  assert.match(entry, /export\s*\{[^}]*\bpostJson\b[^}]*\}/);
  assert.match(entry, /export\s+async\s+function\s+bootstrapPortalShell\b/);
  assert.match(entry, /typeof\s+document\s*!==\s*["']undefined["']/);

  // Verify Envoy drawer module streams from /api/agent/chat/stream (with fallback to /api/agent/chat),
  // hydrates & clears /api/agent/sessions, exports parseCopilotSseChunk, supports chat-context + HITL approval,
  // preserves all 5 legacy quick actions, and introduces zero inline JS handlers (strict CSP).
  const drawers = fs.readFileSync(path.join(__dirname, "portico-shell-drawers.js"), "utf8");
  assert.match(drawers, /export\s*\{[^}]*\bparseCopilotSseChunk\b[^}]*\}/);
  assert.match(drawers, /\/api\/agent\/chat\/stream/);
  assert.match(drawers, /\/api\/agent\/chat/);
  assert.match(drawers, /\/api\/agent\/sessions/);
  assert.match(drawers, /portico-copilot-clear-btn/);
  assert.match(drawers, /LIVE STREAM/);
  assert.match(drawers, /hitl_confirmed/);
  assert.match(drawers, /data-copilot-chat-hitl/);
  assert.match(drawers, /kind === "chat-context"/);
  for (const legacy of ["workflow-tasks", "summarize", "query-symbol", "tools", "export-hitl"]) {
    assert.match(drawers, new RegExp(`kind === "${legacy}"`));
  }
  assert.equal(/\bonclick=/i.test(drawers), false, "Found inline onclick= handler in portico-shell-drawers.js");
  assert.equal(/\bonerror=/i.test(drawers), false, "Found inline onerror= handler in portico-shell-drawers.js");
});

test("renderSafeMarkdown renders GFM tables, headings, lists, bold, code, and blocks XSS/javascript URLs", () => {
  const md = [
    "### Data Quality · Score: 99/100",
    "| Check | Result |",
    "|---|---|",
    "| `freshness` | **Pass** — 140ms |",
    "---",
    "- **Upstream:** [Catalog](/catalog/orders) and [Evil](javascript:alert(1))",
    "- <script>alert('xss')</script>",
  ].join("\n");
  const html = renderSafeMarkdown(md);
  assert.match(html, /<h5 class="portico-md-h portico-md-h3">Data Quality/);
  assert.match(html, /<table class="portico-md-table">/);
  assert.match(html, /<code class="portico-md-code mono">freshness<\/code>/);
  assert.match(html, /<strong>Pass<\/strong>/);
  assert.match(html, /<hr class="portico-md-hr" \/>/);
  assert.match(html, /<ul class="portico-md-list">/);
  assert.match(html, /href="\/catalog\/orders"/);
  assert.equal(/javascript:/i.test(html), false, "javascript: URL must be neutralized");
  assert.equal(/<script/i.test(html), false, "raw <script> must be escaped");
});

test("parseCopilotSseChunk parses incremental SSE frames, split chunks, comments, and JSON payloads", () => {
  const chunk1 = [
    ": ping",
    "",
    'event: session\ndata: {"principal":"owner-1","tenant_id":"production","history_count":2}',
    "",
    'event: tool_start\r\ndata: {"step":1,"tool":"workflows.list_tasks","arguments":{}}',
    "",
    'event: tool_result\ndata: {"step":1,"tool":"workflows.list_tasks","decision":"allow","audit_sequence":7}',
    "",
    'event: token\ndata: {"delta":"Found 2 "}',
    "",
    'event: token\ndata: {"delta":"open ',
  ].join("\n");

  const first = parseCopilotSseChunk(chunk1);
  assert.equal(first.events.length, 4);
  assert.equal(first.events[0].event, "session");
  assert.equal(first.events[0].data.principal, "owner-1");
  assert.equal(first.events[0].data.history_count, 2);
  assert.equal(first.events[1].event, "tool_start");
  assert.equal(first.events[1].data.tool, "workflows.list_tasks");
  assert.equal(first.events[2].event, "tool_result");
  assert.equal(first.events[2].data.audit_sequence, 7);
  assert.equal(first.events[3].event, "token");
  assert.equal(first.events[3].data.delta, "Found 2 ");
  assert.match(first.remainder, /^event: token/);

  const chunk2 = `${first.remainder}tasks."}\n\nevent: done\ndata: {"ok":true,"answer":"Found 2 open tasks.","history_count":4}\n\n`;
  const second = parseCopilotSseChunk(chunk2);
  assert.equal(second.remainder, "");
  assert.equal(second.events.length, 2);
  assert.equal(second.events[0].event, "token");
  assert.equal(second.events[0].data.delta, "open tasks.");
  assert.equal(second.events[1].event, "done");
  assert.equal(second.events[1].data.ok, true);
  assert.equal(second.events[1].data.history_count, 4);

  // Non-JSON payload and empty input degrade safely.
  const plain = parseCopilotSseChunk("event: note\ndata: plain text payload\n\n");
  assert.deepEqual(plain.events, [{ event: "note", data: "plain text payload" }]);
  assert.deepEqual(parseCopilotSseChunk(""), { events: [], remainder: "" });
});

test("handleNotificationPushedEvent pops accessible toast with clickable link and updates unread badge", () => {
  const makeNode = (tag) => {
    const listeners = new Map();
    const attrs = new Map();
    return {
      tagName: tag.toUpperCase(),
      id: "",
      type: "",
      href: "",
      className: "",
      textContent: "",
      hidden: true,
      dataset: {},
      children: [],
      setAttribute(name, val) {
        attrs.set(name, String(val));
      },
      getAttribute(name) {
        return attrs.get(name) ?? null;
      },
      removeAttribute(name) {
        attrs.delete(name);
      },
      replaceChildren() {
        this.children.length = 0;
      },
      appendChild(child) {
        this.children.push(child);
      },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      click() {
        listeners.get("click")?.();
      },
    };
  };

  // Pure formatting + unsafe link rejection
  const safeFmt = formatNotificationPushedToast({
    id: "notif-1",
    severity: "critical",
    category: "contract_drift",
    title: "Contract Drift Blocked",
    message: "2 unprotected CDE columns require Cedar policy remediation",
    link: "/policies?draft_slice=data_catalog",
  });
  assert.equal(
    safeFmt.text,
    "Contract Drift Blocked — 2 unprotected CDE columns require Cedar policy remediation",
  );
  assert.equal(safeFmt.severity, "critical");
  assert.equal(safeFmt.link, "/policies?draft_slice=data_catalog");

  const unsafeFmt = formatNotificationPushedToast({
    title: "Unsafe Link",
    message: "Blocked external URL",
    link: "javascript:alert(1)",
  });
  assert.equal(unsafeFmt.link, "");

  const toastEl = makeNode("div");
  const badgeEl = makeNode("span");
  badgeEl.id = "portico-notif-badge";
  badgeEl.textContent = "2";
  badgeEl.dataset.count = "2";

  const mockDoc = {
    getElementById: (id) =>
      id === "portico-toast" ? toastEl : id === "portico-notif-badge" ? badgeEl : null,
    createElement: (tag) => makeNode(tag),
  };
  const dispatched = [];
  const mockWin = {
    dispatchEvent(ev) {
      dispatched.push(ev);
    },
  };

  const detail = handleNotificationPushedEvent(
    {
      id: "notif-sub-42",
      severity: "critical",
      category: "marketplace_subscription",
      title: "Subscription Approved",
      message: "Access granted for prod-orders-gold",
      link: "/marketplace/prod-orders-gold",
    },
    { doc: mockDoc, win: mockWin, principal: "consumer_one", durationMs: 60000 },
  );

  assert.equal(detail.id, "notif-sub-42");
  assert.equal(toastEl.hidden, false);
  assert.equal(toastEl.getAttribute("role"), "status");
  assert.equal(toastEl.getAttribute("aria-live"), "assertive");
  assert.equal(toastEl.getAttribute("data-severity"), "critical");
  assert.equal(toastEl.children.length, 2);
  assert.equal(
    toastEl.children[0].textContent,
    "Subscription Approved — Access granted for prod-orders-gold",
  );
  assert.equal(toastEl.children[1].tagName, "A");
  assert.equal(toastEl.children[1].id, "portico-toast-action-link");
  assert.equal(toastEl.children[1].href, "/marketplace/prod-orders-gold?principal=consumer_one");
  assert.equal(badgeEl.textContent, "3");
  assert.equal(badgeEl.dataset.count, "3");
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].type, "portico.event.v1.notification_pushed");

  // Clicking the toast action link dismisses the toast cleanly (via addEventListener, zero inline onclick).
  toastEl.children[1].click();
  assert.equal(toastEl.hidden, true);

  // When Notification Center handles the event, fallback badge increment does not double-count.
  const centerWin = {
    dispatchEvent(ev) {
      ev.detail.__handledByCenter = true;
    },
  };
  handleNotificationPushedEvent(
    {
      id: "notif-2",
      severity: "info",
      category: "lifecycle",
      title: "Contract Promoted",
      message: "v1.2.0 is now active",
      link: "/marketplace",
    },
    { doc: mockDoc, win: centerWin, durationMs: 60000 },
  );
  assert.equal(toastEl.getAttribute("aria-live"), "polite");
  assert.equal(badgeEl.textContent, "3");
  toastEl.children[1].click();
});

test("static audit: runtime/styles/{tokens,portal}.css are brand-neutral with zero Caspian/tenant overrides", () => {
  for (const cssFile of ["tokens.css", "portal.css"]) {
    const content = fs.readFileSync(path.join(stylesDir, cssFile), "utf8");
    assert.equal(/--sapphire/i.test(content), false, `Found --sapphire in runtime/styles/${cssFile}`);
    assert.equal(/\bcaspian\b/i.test(content), false, `Found caspian in runtime/styles/${cssFile}`);
    assert.equal(
      /data-tenant="sandbox"/i.test(content),
      false,
      `Found sandbox tenant override in runtime/styles/${cssFile}`,
    );
    assert.equal(
      /data-tenant="meridian"/i.test(content),
      false,
      `Found meridian tenant override in runtime/styles/${cssFile}`,
    );
  }
});

test("normalizeGovernanceTelemetry & renderGovernanceContractsRowsHtml handle aligned, drift, and empty payloads safely", () => {
  const missing = normalizeGovernanceTelemetry(null);
  assert.equal(missing.available, false);
  assert.equal(missing.activeContractsText, "—");
  assert.equal(missing.criticalDriftText, "—");
  assert.equal(missing.avgDqText, "—");
  assert.equal(missing.dataProductsText, "—");
  assert.equal(missing.subscriptionsText, "—");
  assert.match(renderGovernanceContractsRowsHtml(missing.contracts, missing.available), /not reported/);

  const aligned = normalizeGovernanceTelemetry({
    active_contracts: 4,
    critical_drift_total: 0,
    avg_dq_score: 97.5,
    data_products_total: 3,
    marketplace_subscriptions: 12,
    contracts: [
      {
        name: "Orders Gold <v2>",
        asset_id: "analytics.orders_gold",
        version: "2.0.0",
        dq_score: 97.5,
        cde_count: 2,
        critical_drift: 0,
        cedar_aligned: true,
      },
    ],
  });
  assert.equal(aligned.available, true);
  assert.equal(aligned.activeContractsText, "4");
  assert.equal(aligned.criticalDriftText, "0");
  assert.equal(aligned.avgDqText, "97.5%");
  assert.equal(aligned.dataProductsText, "3");
  assert.equal(aligned.subscriptionsText, "12");
  assert.equal(aligned.pillClass, "pill pill-success mono");
  assert.match(aligned.pillText, /0 drift/);

  const drifted = normalizeGovernanceTelemetry({
    active_contracts: 2,
    critical_drift_total: 3,
    avg_dq_score: 74.2,
    data_products_total: 2,
    marketplace_subscriptions: 5,
    contracts: [
      {
        contract_id: "accounts_silver",
        asset_id: "core.accounts_silver",
        version: "1.4.0",
        dq_score: 74.2,
        cde_count: 4,
        critical_drift: 3,
        cedar_aligned: false,
      },
    ],
  });
  assert.equal(drifted.pillClass, "pill pill-danger mono");
  assert.match(drifted.pillText, /3 critical drift/);

  const html = renderGovernanceContractsRowsHtml(aligned.contracts, true);
  assert.match(html, /Orders Gold &lt;v2&gt;/);
  assert.match(html, /role="progressbar"/);
  assert.match(html, /aria-valuenow="98"/);
  assert.match(html, /pill pill-success mono/);
  assert.equal(/onclick=|onerror=/i.test(html), false);

  const driftHtml = renderGovernanceContractsRowsHtml(drifted.contracts, true);
  assert.match(driftHtml, /pill pill-danger mono/);
  assert.match(driftHtml, /DRIFT \(3\)/);
  assert.match(driftHtml, /portico-bar-fill is-high/);
  assert.equal(/onclick=|onerror=/i.test(driftHtml), false);
});

test("tenant alignment: shared @portico/shell context handles tenant, headers, hrefs, and preserves SSR tenant", async () => {
  const {
    buildApiHeaders,
    buildApiQuery,
    buildPortalHref,
    getActiveTenant,
    getPortalContext,
    postJson,
  } = await import("./portico-shell-core.js");
  const origFetch = globalThis.fetch;
  const origWindow = globalThis.window;
  const origDocument = globalThis.document;
  let captured = null;
  try {
    globalThis.window = { location: { origin: "http://127.0.0.1:3040", search: "?principal=alice&tenant=meridian" } };
    globalThis.document = {
      documentElement: { dataset: { principal: "alice", tenantId: "meridian", readOnly: "false", authSource: "dev-switcher" } },
    };
    assert.equal(getActiveTenant(), "meridian");
    const ctx = getPortalContext();
    assert.equal(ctx.principal, "alice");
    assert.equal(ctx.tenant, "meridian");
    assert.equal(ctx.isDefaultTenant, false);
    assert.equal(buildApiQuery({}, { tab: "views" }), "?principal=alice&tenant=meridian&tab=views");
    assert.equal(buildApiHeaders({}, { Accept: "application/json" })["X-Portico-Tenant"], "meridian");
    assert.equal(
      buildPortalHref("/workflows/wf-50", {}, { focus: "1" }),
      "/workflows/wf-50?principal=alice&tenant=meridian&focus=1",
    );

    globalThis.fetch = async (url, init) => {
      captured = { url, init };
      return { ok: true, status: 200, text: async () => '{"ok":true}' };
    };
    await new Promise((resolve, reject) => {
      postJson("/api/workflows/tasks/t-1/submit?principal=alice", "{}", resolve, reject);
    });
    assert.equal(captured.init.headers["X-Portico-Tenant"], "meridian");

    globalThis.window = { location: { origin: "http://127.0.0.1:3040", search: "?principal=alice" } };
    globalThis.document = { documentElement: { dataset: { principal: "alice", tenantId: "sandbox" } } };
    await new Promise((resolve, reject) => {
      postJson("/api/workflows/tasks/t-2/submit?principal=alice", "{}", resolve, reject);
    });
    assert.equal(captured.init.headers["X-Portico-Tenant"], "sandbox");
  } finally {
    globalThis.fetch = origFetch;
    globalThis.window = origWindow;
    globalThis.document = origDocument;
  }

  const prefsSrc = fs.readFileSync(path.join(__dirname, "portico-shell-prefs.js"), "utf8");
  assert.match(prefsSrc, /prefs\.tenant\s*=\s*serverTenant/);
  assert.match(prefsSrc, /navigateForTenantChange/);

  // Ensure no duplicate local getActiveTenant definitions exist in shell modules.
  const personaSrc = fs.readFileSync(path.join(__dirname, "portico-shell-persona.js"), "utf8");
  assert.equal(/function\s+getActiveTenant\b/.test(personaSrc), false);
  const coreSrc = fs.readFileSync(path.join(__dirname, "portico-shell-core.js"), "utf8");
  const activeTenantFn = coreSrc.slice(
    coreSrc.indexOf("export function getActiveTenant"),
    coreSrc.indexOf("export function getPortalContext"),
  );
  assert.equal(/localStorage/.test(activeTenantFn), false);
});

test("feature flags client API normalizes config, evaluates flags, and applies declarative DOM gating", async () => {
  const {
    applyDeclarativeFeatureFlags,
    getFeatureFlags,
    isFeatureEnabled,
    normalizeShellConfig,
  } = await import("./portico-shell-core.js");

  const norm = normalizeShellConfig({
    featureFlags: {
      "ui.copilot_drawer": false,
      "slice.markets": true,
      "bad.nonbool": "yes",
    },
  });
  assert.deepEqual(norm.featureFlags, {
    "ui.copilot_drawer": false,
    "slice.markets": true,
  });

  const origWindow = globalThis.window;
  try {
    globalThis.window = { __porticoFeatureFlags: { "ui.copilot_drawer": false, "slice.markets": true } };
    assert.deepEqual(getFeatureFlags(), { "ui.copilot_drawer": false, "slice.markets": true });
    assert.equal(isFeatureEnabled("ui.copilot_drawer", true), false);
    assert.equal(isFeatureEnabled("slice.markets", false), true);
    assert.equal(isFeatureEnabled("ui.unknown_flag", true), true);
    assert.equal(isFeatureEnabled("ui.unknown_flag", false), false);

    // Declarative DOM gating test with minimal DOM stubs
    const attrs = new Map([["data-feature-flag", "ui.copilot_drawer"]]);
    const el = {
      hidden: false,
      dataset: {},
      getAttribute: (k) => attrs.get(k) ?? null,
      setAttribute: (k, v) => attrs.set(k, v),
      removeAttribute: (k) => attrs.delete(k),
    };
    const fakeDoc = {
      documentElement: { dataset: { ffCopilot: "on" } },
      querySelectorAll: (sel) => (sel === "[data-feature-flag]" ? [el] : []),
    };
    applyDeclarativeFeatureFlags({ "ui.copilot_drawer": false }, fakeDoc);
    assert.equal(fakeDoc.documentElement.dataset.ffCopilot, "off");
    assert.equal(el.hidden, true);
    assert.equal(attrs.get("data-feature-disabled"), "true");

    applyDeclarativeFeatureFlags({ "ui.copilot_drawer": true }, fakeDoc);
    assert.equal(fakeDoc.documentElement.dataset.ffCopilot, "on");
    assert.equal(el.hidden, false);
    assert.equal(attrs.has("data-feature-disabled"), false);
  } finally {
    globalThis.window = origWindow;
  }

  // Verify SSE module wires `feature_flags_updated` across EventSource and BroadcastChannel.
  const sseMod = fs.readFileSync(path.join(__dirname, "portico-shell-sse.js"), "utf8");
  assert.match(sseMod, /addEventListener\(\s*["']feature_flags_updated["']/);
  const entryMod = fs.readFileSync(path.join(__dirname, "portico-portal-shell.js"), "utf8");
  assert.match(entryMod, /\bisFeatureEnabled\b/);
  assert.match(entryMod, /\bgetFeatureFlags\b/);
});
