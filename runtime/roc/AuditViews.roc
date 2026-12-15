# Pure Roc 0.1.0 SSR + Hypermedia Fragment Views: `AuditViews` (Core `portico-web`)
# Single source of truth for BOTH initial Axum SSR (`GET /audit`) and live Datastar/HTMX-style
# morphing fragments (`GET /api/audit/fragments/ledger`):
# - Live KPI strip (Shown, Allow, Deny, OBO Revoked, W3C Traces), filter controls, quick-filter chips,
#   and keyed audit ledger table rows (`data-audit-seq`, `data-inspect-trace`)
# - Zero external dependencies; transpiled to Rust via `roc-forge build --emit=rs`
# - Verified identically under native `roc check` / `roc test` AND `cargo test`

import web.Html
import web.Attr

AuditViews :: {}.{
    AuditEntryRow : {
        sequence : U64,
        trace_id : Str,
        trace_short : Str,
        trace_filter_href : Str,
        actor_id : Str,
        subject_id : Str,
        delegation_id : Str,
        principal_kind : Str,
        action : Str,
        resource : Str,
        decision : Str,
        decision_pill : Str,
        reason : Str,
        policy_ids_csv : Str,
    }

    AuditLedgerState : {
        principal_slug : Str,
        decision : Str,
        decision_lower : Str,
        actor : Str,
        action : Str,
        trace_id : Str,
        total_count : U64,
        shown_count : U64,
        allow_count : U64,
        deny_count : U64,
        revoked_count : U64,
        trace_count : U64,
        latest_seq : U64,
        json_url : Str,
        csv_url : Str,
        fragment_base : Str,
        page_base : Str,
    }

    build_query_suffix : Str, Str, Str, Str -> Str
    build_query_suffix = |decision, actor, action, trace_id| {
        s1 = if decision == "" { "" } else { "&decision=${decision}" }
        s2 = if actor == "" { s1 } else { "${s1}&actor=${actor}" }
        s3 = if action == "" { s2 } else { "${s2}&action=${action}" }
        if trace_id == "" { s3 } else { "${s3}&trace_id=${trace_id}" }
    }

    ledger_fragment_url : AuditLedgerState, Str, Str, Str, Str -> Str
    ledger_fragment_url = |st, decision, actor, action, trace_id|
        "${st.fragment_base}${build_query_suffix(decision, actor, action, trace_id)}"

    render_audit_row : AuditEntryRow -> Html.VNode({})
    render_audit_row = |rec| {
        trace_cell =
            if rec.trace_id == "" {
                Html.span([Attr.class("text-muted")], [Html.text("—")])
            } else {
                Html.div(
                    [Attr.class("w-inline"), Attr.style("gap", "4px")],
                    [
                        Html.a(
                            [
                                Attr.class("pill mono"),
                                Attr.style("text-decoration", "none"),
                                Attr.style("font-size", "10px"),
                                Attr.href(rec.trace_filter_href),
                                Attr.title("Filter by W3C trace_id: ${rec.trace_id}"),
                            ],
                            [Html.text("${rec.trace_short}…")],
                        ),
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class("btn btn-sm"),
                                Attr.style("padding", "1px 6px"),
                                Attr.style("font-size", "10px"),
                                Attr.style("height", "20px"),
                                Attr.data("inspect-trace", rec.trace_id),
                                Attr.title("Inspect correlated hops for trace ${rec.trace_short}"),
                            ],
                            [Html.text("Inspect")],
                        ),
                    ],
                )
            }

        is_obo = rec.subject_id != "" and rec.delegation_id != "" and rec.subject_id != rec.actor_id
        principal_cell =
            if is_obo {
                Html.fragment([
                    Html.div([], [Html.strong([], [Html.text(rec.actor_id)]), Html.text(" → ${rec.subject_id}")]),
                    Html.div([Attr.class("text-muted"), Attr.style("font-size", "10px")], [Html.text("${rec.principal_kind} · ${rec.delegation_id}")]),
                ])
            } else {
                Html.fragment([
                    Html.div([], [Html.strong([], [Html.text(rec.actor_id)])]),
                    Html.div([Attr.class("text-muted"), Attr.style("font-size", "10px")], [Html.text(rec.principal_kind)]),
                ])
            }

        policy_sub =
            if rec.policy_ids_csv == "" {
                Html.none({})
            } else {
                Html.div(
                    [Attr.class("mono text-muted"), Attr.style("font-size", "10px"), Attr.style("margin-top", "2px")],
                    [Html.text("policies: ${rec.policy_ids_csv}")],
                )
            }

        Html.keyed(
            "tr",
            "audit-${rec.sequence.to_str()}",
            [Attr.data("audit-seq", rec.sequence.to_str())],
            [
                Html.td([Attr.class("mono")], [Html.text("#${rec.sequence.to_str()}")]),
                Html.td([Attr.class("mono")], [trace_cell]),
                Html.td([Attr.class("mono"), Attr.style("white-space", "normal")], [principal_cell]),
                Html.td([Attr.class("mono"), Attr.style("white-space", "normal")], [Html.text(rec.action)]),
                Html.td(
                    [
                        Attr.class("mono"),
                        Attr.style("white-space", "normal"),
                        Attr.style("max-width", "170px"),
                        Attr.style("word-break", "break-word"),
                    ],
                    [Html.text(rec.resource)],
                ),
                Html.td([], [Html.span([Attr.class(rec.decision_pill)], [Html.text(rec.decision)])]),
                Html.td(
                    [Attr.style("white-space", "normal"), Attr.style("max-width", "300px")],
                    [Html.div([], [Html.text(rec.reason)]), policy_sub],
                ),
            ],
        )
    }

    render_ledger_region : List(AuditEntryRow), AuditLedgerState -> Html.VNode({})
    render_ledger_region = |rows, st| {
        has_filters = st.decision != "" or st.actor != "" or st.action != "" or st.trace_id != ""
        count_badge =
            if has_filters {
                "${st.shown_count.to_str()} of ${st.total_count.to_str()} entries"
            } else {
                "${st.shown_count.to_str()} entries"
            }

        row_nodes =
            if rows.len() == 0 {
                [
                    Html.tr(
                        [Attr.data("audit-empty", "true")],
                        [
                            Html.td(
                                [Attr.colspan(7), Attr.class("text-muted")],
                                [Html.text("No matching audit records. Clear filters or run queries, approvals, or access updates to populate the ledger.")],
                            ),
                        ],
                    ),
                ]
            } else {
                rows |> List.map(render_audit_row)
            }

        policy_active = st.action == "Policy" and st.decision == ""
        sod_active = st.decision_lower == "deny" and st.action == "ApprovePolicy"
        revoked_active = st.decision_lower == "revoked" and st.action == ""

        Html.keyed(
            "div",
            "portico-audit-ledger-region",
            [
                Attr.id("portico-audit-ledger-region"),
                Attr.class("w-stack"),
                Attr.style("gap", "12px"),
                Attr.data("audit-roc-ssr", "true"),
                Attr.data("latest-seq", st.latest_seq.to_str()),
                Attr.data("filter-decision", st.decision),
                Attr.data("filter-actor", st.actor),
                Attr.data("filter-action", st.action),
                Attr.data("filter-trace", st.trace_id),
            ],
            [
                Html.div(
                    [Attr.class("w-row"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap"), Attr.style("align-items", "center")],
                    [
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                            [
                                Html.span([Attr.id("audit-entry-count"), Attr.class("pill pill-primary")], [Html.text(count_badge)]),
                                if has_filters {
                                    Html.button(
                                        [
                                            Attr.type_("button"),
                                            Attr.class("btn btn-sm"),
                                            Attr.data("audit-reset-filters", "true"),
                                            Attr.hm_get(st.fragment_base),
                                            Attr.hm_target("#portico-audit-ledger-region"),
                                            Attr.hm_swap("morph"),
                                        ],
                                        [Html.text("Reset Active Filters")],
                                    )
                                } else {
                                    Html.none({})
                                },
                            ],
                        ),
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                            [
                                Html.a([Attr.class("btn btn-sm"), Attr.href(st.json_url), Attr.attr("target", "_blank"), Attr.attr("rel", "noopener")], [Html.text("Export JSON")]),
                                Html.a([Attr.class("btn btn-sm"), Attr.href(st.csv_url), Attr.attr("download", "portico-audit-ledger.csv")], [Html.text("Export CSV")]),
                                Html.button(
                                    [
                                        Attr.type_("button"),
                                        Attr.class("btn btn-sm btn-primary"),
                                        Attr.data("audit-refresh", "true"),
                                        Attr.hm_get(ledger_fragment_url(st, st.decision, st.actor, st.action, st.trace_id)),
                                        Attr.hm_target("#portico-audit-ledger-region"),
                                        Attr.hm_swap("morph"),
                                    ],
                                    [Html.text("Refresh")],
                                ),
                            ],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.id("audit-kpi-strip"), Attr.class("portico-kpi-strip")],
                    [
                        Html.div(
                            [Attr.class("portico-kpi-cell")],
                            [
                                Html.span([Attr.id("audit-kpi-total"), Attr.class("portico-kpi-val mono")], [Html.text(st.shown_count.to_str())]),
                                Html.span([Attr.class("portico-kpi-lbl")], [Html.text("Shown Entries")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-kpi-cell")],
                            [
                                Html.span([Attr.id("audit-kpi-allow"), Attr.class("portico-kpi-val mono"), Attr.style("color", "#15803d")], [Html.text(st.allow_count.to_str())]),
                                Html.span([Attr.class("portico-kpi-lbl")], [Html.text("Allowed")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-kpi-cell")],
                            [
                                Html.span([Attr.id("audit-kpi-deny"), Attr.class("portico-kpi-val mono"), Attr.style("color", "#b45309")], [Html.text(st.deny_count.to_str())]),
                                Html.span([Attr.class("portico-kpi-lbl")], [Html.text("Denied")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-kpi-cell")],
                            [
                                Html.span([Attr.id("audit-kpi-revoked"), Attr.class("portico-kpi-val mono"), Attr.style("color", "#b91c1c")], [Html.text(st.revoked_count.to_str())]),
                                Html.span([Attr.class("portico-kpi-lbl")], [Html.text("OBO Revoked")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-kpi-cell")],
                            [
                                Html.span([Attr.id("audit-kpi-traces"), Attr.class("portico-kpi-val mono"), Attr.style("color", "var(--color-primary,#0369a1)")], [Html.text(st.trace_count.to_str())]),
                                Html.span([Attr.class("portico-kpi-lbl")], [Html.text("W3C Traces")]),
                            ],
                        ),
                    ],
                ),
                Html.form(
                    [
                        Attr.attr("method", "GET"),
                        Attr.attr("action", "/audit"),
                        Attr.class("w-inline"),
                        Attr.style("flex-wrap", "wrap"),
                        Attr.style("gap", "8px"),
                        Attr.style("padding", "10px 12px"),
                        Attr.style("background", "var(--surface-subtle,#f8fafc)"),
                        Attr.style("border", "1px solid var(--border-subtle,#e2e8f0)"),
                        Attr.style("border-radius", "8px"),
                    ],
                    [
                        Html.input([Attr.type_("hidden"), Attr.name("principal"), Attr.value(st.principal_slug)], []),
                        Html.label(
                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("font-size", "12px")],
                            [
                                Html.span([Attr.class("text-muted")], [Html.text("Decision")]),
                                Html.select(
                                    [
                                        Attr.id("audit-filter-decision"),
                                        Attr.name("decision"),
                                        Attr.class("input"),
                                        Attr.style("height", "28px"),
                                        Attr.style("font-size", "12px"),
                                        Attr.hm_get(ledger_fragment_url(st, "", st.actor, st.action, st.trace_id)),
                                        Attr.hm_target("#portico-audit-ledger-region"),
                                        Attr.hm_swap("morph"),
                                    ],
                                    [
                                        Html.option([Attr.value(""), Attr.selected(st.decision_lower == "")], [Html.text("All")]),
                                        Html.option([Attr.value("allow"), Attr.selected(st.decision_lower == "allow")], [Html.text("allow")]),
                                        Html.option([Attr.value("deny"), Attr.selected(st.decision_lower == "deny")], [Html.text("deny")]),
                                        Html.option([Attr.value("revoked"), Attr.selected(st.decision_lower == "revoked")], [Html.text("revoked")]),
                                    ],
                                ),
                            ],
                        ),
                        Html.label(
                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("font-size", "12px")],
                            [
                                Html.span([Attr.class("text-muted")], [Html.text("Actor")]),
                                Html.input(
                                    [
                                        Attr.id("audit-filter-actor"),
                                        Attr.type_("search"),
                                        Attr.name("actor"),
                                        Attr.value(st.actor),
                                        Attr.placeholder("actor id"),
                                        Attr.class("input"),
                                        Attr.style("height", "28px"),
                                        Attr.style("width", "130px"),
                                        Attr.style("font-size", "12px"),
                                        Attr.hm_get(ledger_fragment_url(st, st.decision, "", st.action, st.trace_id)),
                                        Attr.hm_target("#portico-audit-ledger-region"),
                                        Attr.hm_swap("morph"),
                                        Attr.hm_trigger("input delay:150ms, search"),
                                    ],
                                    [],
                                ),
                            ],
                        ),
                        Html.label(
                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("font-size", "12px")],
                            [
                                Html.span([Attr.class("text-muted")], [Html.text("Action")]),
                                Html.input(
                                    [
                                        Attr.id("audit-filter-action"),
                                        Attr.type_("search"),
                                        Attr.name("action"),
                                        Attr.value(st.action),
                                        Attr.placeholder("Action::ViewAudit"),
                                        Attr.class("input"),
                                        Attr.style("height", "28px"),
                                        Attr.style("width", "150px"),
                                        Attr.style("font-size", "12px"),
                                        Attr.hm_get(ledger_fragment_url(st, st.decision, st.actor, "", st.trace_id)),
                                        Attr.hm_target("#portico-audit-ledger-region"),
                                        Attr.hm_swap("morph"),
                                        Attr.hm_trigger("input delay:150ms, search"),
                                    ],
                                    [],
                                ),
                            ],
                        ),
                        Html.label(
                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("font-size", "12px")],
                            [
                                Html.span([Attr.class("text-muted")], [Html.text("Trace ID")]),
                                Html.input(
                                    [
                                        Attr.id("audit-filter-trace"),
                                        Attr.type_("search"),
                                        Attr.name("trace_id"),
                                        Attr.value(st.trace_id),
                                        Attr.placeholder("W3C 32-hex trace_id"),
                                        Attr.class("input mono"),
                                        Attr.style("height", "28px"),
                                        Attr.style("width", "190px"),
                                        Attr.style("font-size", "12px"),
                                        Attr.hm_get(ledger_fragment_url(st, st.decision, st.actor, st.action, "")),
                                        Attr.hm_target("#portico-audit-ledger-region"),
                                        Attr.hm_swap("morph"),
                                        Attr.hm_trigger("input delay:150ms, search"),
                                    ],
                                    [],
                                ),
                            ],
                        ),
                        Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Filter")]),
                        Html.a(
                            [
                                Attr.class("btn btn-sm"),
                                Attr.href(st.page_base),
                                Attr.data("audit-clear", "true"),
                                Attr.hm_get(st.fragment_base),
                                Attr.hm_target("#portico-audit-ledger-region"),
                                Attr.hm_swap("morph"),
                            ],
                            [Html.text("Clear")],
                        ),
                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("margin-left", "auto")], [Html.text("Quick filters:")]),
                        Html.a(
                            [
                                Attr.class(if policy_active { "btn btn-sm btn-primary" } else { "btn btn-sm" }),
                                Attr.data("audit-chip", "policy"),
                                Attr.aria_pressed(policy_active),
                                Attr.href("${st.page_base}&action=Policy"),
                                Attr.hm_get(ledger_fragment_url(st, "", "", "Policy", "")),
                                Attr.hm_target("#portico-audit-ledger-region"),
                                Attr.hm_swap("morph"),
                            ],
                            [Html.text("Policy Changes")],
                        ),
                        Html.a(
                            [
                                Attr.class(if sod_active { "btn btn-sm btn-primary" } else { "btn btn-sm" }),
                                Attr.data("audit-chip", "sod"),
                                Attr.aria_pressed(sod_active),
                                Attr.href("${st.page_base}&decision=deny&action=ApprovePolicy"),
                                Attr.hm_get(ledger_fragment_url(st, "deny", "", "ApprovePolicy", "")),
                                Attr.hm_target("#portico-audit-ledger-region"),
                                Attr.hm_swap("morph"),
                            ],
                            [Html.text("SoD Denials")],
                        ),
                        Html.a(
                            [
                                Attr.class(if revoked_active { "btn btn-sm btn-primary" } else { "btn btn-sm" }),
                                Attr.data("audit-chip", "revoked"),
                                Attr.aria_pressed(revoked_active),
                                Attr.href("${st.page_base}&decision=revoked"),
                                Attr.hm_get(ledger_fragment_url(st, "revoked", "", "", "")),
                                Attr.hm_target("#portico-audit-ledger-region"),
                                Attr.hm_swap("morph"),
                            ],
                            [Html.text("OBO Revoked")],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.class("portico-table-wrap")],
                    [
                        Html.table(
                            [Attr.class("portico-table portico-table-compact")],
                            [
                                Html.thead(
                                    [],
                                    [
                                        Html.tr(
                                            [],
                                            [
                                                Html.th([], [Html.text("Seq")]),
                                                Html.th([], [Html.text("Trace ID")]),
                                                Html.th([], [Html.text("Principal")]),
                                                Html.th([], [Html.text("Action")]),
                                                Html.th([], [Html.text("Resource")]),
                                                Html.th([], [Html.text("Decision")]),
                                                Html.th([], [Html.text("Reason & Policies")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.tbody([Attr.id("audit-table-body")], row_nodes),
                            ],
                        ),
                    ],
                ),
            ],
        )
    }

    render_ledger_region_html : List(AuditEntryRow), AuditLedgerState -> Str
    render_ledger_region_html = |rows, st|
        Html.to_html(render_ledger_region(rows, st))

    # -------------------------------------------------------------------------
    # W3C Trace Inspector Drawer Hops
    # -------------------------------------------------------------------------

    TraceHopRow : {
        hop_num : U64,
        sequence : U64,
        decision : Str,
        decision_pill : Str,
        action : Str,
        resource : Str,
        actor_label : Str,
        policies_csv : Str,
        reason : Str,
    }

    render_trace_hops_html : List(TraceHopRow) -> Str
    render_trace_hops_html = |hops| {
        children =
            if hops.len() == 0 {
                [Html.div([Attr.class("text-muted")], [Html.text("No correlated hops found for this trace.")])]
            } else {
                hops
                |> List.map(|h|
                    Html.keyed(
                        "div",
                        "hop-${h.sequence.to_str()}",
                        [
                            Attr.class("w-row"),
                            Attr.style("padding", "6px 10px"),
                            Attr.style("background", "#fff"),
                            Attr.style("border", "1px solid var(--border-subtle,#e2e8f0)"),
                            Attr.style("border-radius", "6px"),
                            Attr.style("gap", "10px"),
                        ],
                        [
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                [
                                    Html.span([Attr.class("pill mono")], [Html.text("Hop ${h.hop_num.to_str()} · #${h.sequence.to_str()}")]),
                                    Html.span([Attr.class(h.decision_pill)], [Html.text(h.decision)]),
                                    Html.span([Attr.class("mono")], [Html.strong([], [Html.text(h.action)]), Html.text(" → ${h.resource}")]),
                                    Html.span([Attr.class("pill mono")], [Html.text(h.actor_label)]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("text-muted mono"), Attr.style("font-size", "11px")],
                                [Html.text("policies=[${if h.policies_csv == "" { "—" } else { h.policies_csv }}] · ${h.reason}")],
                            ),
                        ],
                    )
                )
            }
        Html.to_html(
            Html.div(
                [
                    Attr.id("portico-trace-drawer-body"),
                    Attr.class("w-stack"),
                    Attr.style("gap", "6px"),
                    Attr.data("audit-trace-roc-ssr", "true"),
                    Attr.data("hop-count", hops.len().to_str()),
                ],
                children,
            ),
        )
    }

    audit_header_and_trace_drawer_vnode : Str -> Html.VNode({})
    audit_header_and_trace_drawer_vnode = |principal_slug|
        Html.fragment([
            Html.header(
                [
                    Attr.class("portico-catalog-header-bar portico-page-header-bar"),
                    Attr.aria_label("Immutable Audit Ledger Overview"),
                    Attr.title("Every capability execution, access denial, column mask, and AI Agent OBO revocation streams live with W3C trace_id correlation."),
                ],
                [
                    Html.div(
                        [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                        [
                            Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text("Immutable Audit Ledger")]),
                            Html.div(
                                [Attr.class("portico-catalog-stats portico-page-stats")],
                                [
                                    Html.span([Attr.id("audit-chain-pill"), Attr.class("pill pill-success mono"), Attr.title("Cryptographic SHA-256 tamper-evident hash chain verification")], [Html.text("SHA-256 CHAIN VERIFIED")]),
                                    Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                    Html.span([Attr.class("portico-cat-stat")], [Html.text("W3C "), Html.code([], [Html.text("trace_id")]), Html.text(" correlated")]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                        [
                            Html.button([Attr.type_("button"), Attr.id("audit-live-toggle"), Attr.class("btn btn-sm pill-success"), Attr.data("live", "true")], [Html.text("LIVE STREAM: ON")]),
                        ],
                    ),
                ],
            ),
            Html.div(
                [
                    Attr.id("portico-trace-drawer"),
                    Attr.class("w-card w-stack"),
                    Attr.hidden(True),
                    Attr.style("padding", "12px 14px"),
                    Attr.style("border-left", "4px solid var(--color-primary,#0369a1)"),
                    Attr.style("background", "var(--surface-subtle,#f8fafc)"),
                ],
                [
                    Html.div(
                        [Attr.class("w-row")],
                        [
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.span([Attr.class("pill pill-primary mono")], [Html.text("W3C TRACE INSPECTOR")]),
                                    Html.code([Attr.id("portico-trace-drawer-id"), Attr.style("font-size", "12px")], [Html.text("—")]),
                                    Html.span([Attr.id("portico-trace-drawer-hops"), Attr.class("pill mono")], [Html.text("0 hops")]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.a([Attr.id("portico-trace-drawer-filter-link"), Attr.class("btn btn-sm"), Attr.href("/audit?principal=${principal_slug}")], [Html.text("Filter Table")]),
                                    Html.a([Attr.id("portico-trace-drawer-csv-link"), Attr.class("btn btn-sm"), Attr.href("/api/audit?format=csv")], [Html.text("Export Trace CSV")]),
                                    Html.button([Attr.type_("button"), Attr.id("portico-trace-drawer-close"), Attr.class("btn btn-sm")], [Html.text("Close")]),
                                ],
                            ),
                        ],
                    ),
                    Html.div([Attr.id("portico-trace-drawer-body"), Attr.class("w-stack"), Attr.style("gap", "6px")], []),
                ],
            ),
        ])

    render_audit_header_and_trace_drawer_html : Str -> Str
    render_audit_header_and_trace_drawer_html = |principal_slug|
        Html.to_html(audit_header_and_trace_drawer_vnode(principal_slug))

    render_audit_console_page_html : List(AuditEntryRow), AuditLedgerState -> Str
    render_audit_console_page_html = |rows, st|
        Html.to_html(
            Html.section(
                [
                    Attr.id("portico-audit-console"),
                    Attr.class("portico-card w-stack"),
                    Attr.data("principal", st.principal_slug),
                    Attr.data("latest-seq", st.latest_seq.to_str()),
                    Attr.data("filter-decision", st.decision),
                    Attr.data("filter-actor", st.actor),
                    Attr.data("filter-action", st.action),
                    Attr.data("filter-trace", st.trace_id),
                ],
                [
                    audit_header_and_trace_drawer_vnode(st.principal_slug),
                    render_ledger_region(rows, st),
                ],
            )
        )
}

expect {
    e1 = {
        sequence: 42,
        trace_id: "0123456789abcdef0123456789abcdef",
        trace_short: "0123456789",
        trace_filter_href: "/audit?principal=alice&trace_id=0123456789abcdef0123456789abcdef",
        actor_id: "agent-copilot",
        subject_id: "alice",
        delegation_id: "del-99",
        principal_kind: "AiAgent",
        action: "Action::ViewAudit",
        resource: "portico.audit",
        decision: "allow",
        decision_pill: "pill pill-success",
        reason: "Permitted by Cedar policy",
        policy_ids_csv: "audit_governors",
    }
    st = {
        principal_slug: "alice",
        decision: "",
        decision_lower: "",
        actor: "",
        action: "",
        trace_id: "",
        total_count: 10,
        shown_count: 1,
        allow_count: 1,
        deny_count: 0,
        revoked_count: 0,
        trace_count: 1,
        latest_seq: 42,
        json_url: "/api/audit",
        csv_url: "/api/audit?format=csv",
        fragment_base: "/api/audit/fragments/ledger?principal=alice",
        page_base: "/audit?principal=alice",
    }
    h = AuditViews.render_ledger_region_html([e1], st)
    h_empty = AuditViews.render_ledger_region_html([], { ..st, decision: "revoked", decision_lower: "revoked", shown_count: 0, allow_count: 0 })

    h.contains("data-audit-roc-ssr=\"true\"")
        and h.contains("data-audit-seq=\"42\"")
        and h.contains("data-inspect-trace=\"0123456789abcdef0123456789abcdef\"")
        and h.contains("agent-copilot")
        and h.contains("del-99")
        and h_empty.contains("data-audit-empty=\"true\"")
        and h_empty.contains("0 of 10 entries")
        and h_empty.contains("data-audit-reset-filters=\"true\"")
}
