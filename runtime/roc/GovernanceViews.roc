# Pure Roc 0.1.0 SSR + Hypermedia Fragment Views: `GovernanceViews` (Core `portico-web`)
# Single source of truth for Cedar Policies (`/policies`) & AI Agents / MCP Governance (`/agents`):
# - Loaded Slice Policies accordion cards (`data-policy-slice`, `data-policy-pill`)
# - Cedar Policy Promotion Queue (`#policy-proposals-body`) with SoD approval / rollback actions
# - Active OBO Delegation Registry rows (`data-delegation`)
# - Interactive Manifest-Derived MCP Tool Catalog (`#mcp-catalog-region`) with live search & HITL/OBO pills
# - Zero external dependencies; transpiled to Rust via `roc-forge build --emit=rs`

import web.Html
import web.Attr

GovernanceViews :: {}.{
    PolicySliceCard : {
        slice_id : Str,
        policy_count : U64,
        policy_ids : List(Str),
        raw_cedar : Str,
    }

    PolicySiblingLink : {
        policy_id : Str,
        href : Str,
        is_current : Bool,
    }

    PolicyDetailModel : {
        slice_id : Str,
        policy_id : Str,
        effect_label : Str,
        effect_tone : Str,
        principal_scope : Str,
        action_scope : Str,
        resource_scope : Str,
        conditions_summary : Str,
        is_obo_guardrail : Bool,
        policy_source : Str,
        slice_policy_count : U64,
        playground_href : Str,
        all_policies_href : Str,
        search_href : Str,
        can_open_playground : Bool,
        siblings : List(PolicySiblingLink),
    }

    PolicyProposalRow : {
        id : Str,
        slice_id : Str,
        policy_count : U64,
        proposer : Str,
        second_governor : Str,
        status : Str,
        applied_generation : U64,
        approved_by : Str,
        rejected_by : Str,
        rolled_back_by : Str,
    }

    OboDelegationRow : {
        delegation_id : Str,
        agent_label : Str,
        subject_label : Str,
        role_badge : Str,
        status_pill_class : Str,
        status_text : Str,
        toggle_label : Str,
        revoked_str : Str,
    }

    McpToolRow : {
        name : Str,
        slice_id : Str,
        action : Str,
        require_human_approval : Bool,
        allow_autonomous : Bool,
        search_hay : Str,
    }

    McpCatalogState : {
        mode : Str,
        query : Str,
        query_lower : Str,
        fragment_base : Str,
    }

    matches_query_terms : Str, Str -> Bool
    matches_query_terms = |hay, query_lower| {
        if query_lower == "" {
            True
        } else {
            query_lower
            |> Str.split_on(" ")
            |> List.all(|term| term == "" or hay.contains(term))
        }
    }

    policy_slice_cards_vnode : List(PolicySliceCard) -> Html.VNode({})
    policy_slice_cards_vnode = |slices| {
        cards =
            slices
            |> List.map(|s| {
                pills =
                    s.policy_ids
                    |> List.map(|pid|
                        Html.span(
                            [Attr.class("pill mono"), Attr.data("policy-pill", pid), Attr.style("font-size", "11px")],
                            [Html.text("@${pid}")],
                        )
                    )
                Html.keyed(
                    "details",
                    "pslice-${s.slice_id}",
                    [Attr.class("w-card"), Attr.style("padding", "12px 14px"), Attr.data("policy-slice", s.slice_id)],
                    [
                        Html.node(
                            "summary",
                            [
                                Attr.style("cursor", "pointer"),
                                Attr.style("display", "flex"),
                                Attr.style("align-items", "center"),
                                Attr.style("justify-content", "space-between"),
                                Attr.style("gap", "8px"),
                                Attr.style("list-style", "none"),
                            ],
                            [
                                Html.span(
                                    [Attr.class("w-inline")],
                                    [
                                        Html.strong([Attr.class("mono"), Attr.style("font-size", "13px")], [Html.text(s.slice_id)]),
                                        Html.span([Attr.class("pill pill-primary mono"), Attr.data("slice-rule-count", s.slice_id)], [Html.text("${s.policy_count.to_str()} rules")]),
                                        Html.span([Attr.class("pill pill-success mono")], [Html.text("Capability: ${s.slice_id}")]),
                                    ],
                                ),
                                Html.span([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("View policy rules")]),
                            ],
                        ),
                        Html.div(
                            [
                                Attr.class("w-inline"),
                                Attr.data("slice-policy-ids", s.slice_id),
                                Attr.style("flex-wrap", "wrap"),
                                Attr.style("gap", "6px"),
                                Attr.style("margin", "10px 0 8px"),
                            ],
                            pills,
                        ),
                        Html.node(
                            "pre",
                            [
                                Attr.class("mono"),
                                Attr.data("slice-cedar", s.slice_id),
                                Attr.data("code-lang", "cedar"),
                                Attr.style("margin", "0"),
                                Attr.style("padding", "10px"),
                                Attr.style("background", "#0f172a"),
                                Attr.style("color", "#e2e8f0"),
                                Attr.style("border-radius", "6px"),
                                Attr.style("overflow-x", "auto"),
                                Attr.style("font-size", "12px"),
                                Attr.style("line-height", "1.45"),
                            ],
                            [Html.text(s.raw_cedar)],
                        ),
                    ],
                )
            })
        Html.fragment(cards)
    }

    render_policy_slice_cards_html : List(PolicySliceCard) -> Str
    render_policy_slice_cards_html = |slices|
        Html.to_html(policy_slice_cards_vnode(slices))

    render_policy_detail_html : PolicyDetailModel -> Str
    render_policy_detail_html = |m| {
        obo_pill =
            if m.is_obo_guardrail {
                Html.span([Attr.class("pill pill-warn")], [Html.text("AI Agent / OBO Guardrail")])
            } else {
                Html.none({})
            }
        playground_btn =
            if m.can_open_playground {
                Html.a(
                    [Attr.class("btn btn-primary btn-sm"), Attr.href(m.playground_href)],
                    [Html.text("Open in Policy Playground →")],
                )
            } else {
                Html.none({})
            }
        sibling_nodes =
            m.siblings
            |> List.map(|sib| {
                cls = if sib.is_current { "pill pill-primary mono" } else { "pill mono" }
                Html.a(
                    [Attr.class(cls), Attr.href(sib.href), Attr.style("text-decoration", "none"), Attr.style("font-size", "11.5px")],
                    [Html.text("@${sib.policy_id}")],
                )
            })
        Html.to_html(
            Html.div([Attr.class("w-stack"), Attr.style("gap", "14px"), Attr.data("policy-detail-roc-ssr", "true"), Attr.data("policy-id", m.policy_id)], [
                Html.div([Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap")], [
                    Html.a([Attr.class("btn btn-sm"), Attr.href(m.all_policies_href)], [Html.text("← All Cedar Policies")]),
                    Html.a([Attr.class("btn btn-sm"), Attr.href(m.search_href)], [Html.text("← Discover Search")]),
                ]),
                Html.header([Attr.class("portico-catalog-header-bar portico-page-header-bar"), Attr.aria_label("Cedar Policy Detail")], [
                    Html.div([Attr.class("portico-catalog-header-lead portico-page-header-lead")], [
                        Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title mono")], [Html.text("@id(\"${m.policy_id}\")")]),
                        Html.span([Attr.class("pill ${m.effect_tone}")], [Html.text(m.effect_label)]),
                        Html.div([Attr.class("portico-catalog-stats portico-page-stats")], [
                            Html.span([Attr.class("portico-cat-stat mono")], [Html.text("Capability: ${m.slice_id}")]),
                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([Attr.class("mono")], [Html.text(m.slice_policy_count.to_str())]), Html.text(" rules in capability")]),
                            obo_pill,
                        ]),
                    ]),
                    Html.div([Attr.class("portico-catalog-header-actions portico-page-header-actions")], [
                        playground_btn,
                    ]),
                ]),
                Html.div([Attr.class("portico-card"), Attr.style("padding", "14px 16px")], [
                    Html.div([Attr.style("display", "grid"), Attr.style("grid-template-columns", "repeat(auto-fit, minmax(210px, 1fr))"), Attr.style("gap", "12px")], [
                        Html.div([Attr.class("w-stack"), Attr.style("gap", "3px")], [
                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("font-weight", "700")], [Html.text("Principal Scope")]),
                            Html.code([Attr.class("mono"), Attr.style("font-size", "12.5px")], [Html.text(m.principal_scope)]),
                        ]),
                        Html.div([Attr.class("w-stack"), Attr.style("gap", "3px")], [
                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("font-weight", "700")], [Html.text("Action Scope")]),
                            Html.code([Attr.class("mono"), Attr.style("font-size", "12.5px")], [Html.text(m.action_scope)]),
                        ]),
                        Html.div([Attr.class("w-stack"), Attr.style("gap", "3px")], [
                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("font-weight", "700")], [Html.text("Resource Scope")]),
                            Html.code([Attr.class("mono"), Attr.style("font-size", "12.5px")], [Html.text(m.resource_scope)]),
                        ]),
                        Html.div([Attr.class("w-stack"), Attr.style("gap", "3px")], [
                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("font-weight", "700")], [Html.text("Conditions & Guardrails")]),
                            Html.span([Attr.style("font-size", "12.5px")], [Html.text(m.conditions_summary)]),
                        ]),
                    ]),
                ]),
                Html.div([Attr.class("portico-card"), Attr.style("padding", "14px 16px")], [
                    Html.div([Attr.class("w-row"), Attr.style("justify-content", "space-between"), Attr.style("align-items", "center"), Attr.style("margin-bottom", "8px")], [
                        Html.strong([Attr.style("font-size", "13.5px")], [Html.text("Policy Definition (Cedar)")]),
                        Html.span([Attr.class("pill pill-info mono")], [Html.text("${m.slice_id}.cedar")]),
                    ]),
                    Html.node(
                        "pre",
                        [
                            Attr.class("mono"),
                            Attr.data("policy-source", m.policy_id),
                            Attr.data("code-lang", "cedar"),
                            Attr.style("margin", "0"),
                            Attr.style("padding", "12px"),
                            Attr.style("background", "#0f172a"),
                            Attr.style("color", "#e2e8f0"),
                            Attr.style("border-radius", "6px"),
                            Attr.style("overflow-x", "auto"),
                            Attr.style("font-size", "12.5px"),
                            Attr.style("line-height", "1.5"),
                        ],
                        [Html.text(m.policy_source)],
                    ),
                ]),
                Html.div([Attr.class("portico-card"), Attr.style("padding", "14px 16px")], [
                    Html.div([Attr.style("font-size", "12px"), Attr.style("font-weight", "700"), Attr.style("margin-bottom", "8px")], [
                        Html.text("Other Policies in Capability \"${m.slice_id}\""),
                    ]),
                    Html.div([Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")], sibling_nodes),
                ]),
            ]),
        )
    }

    render_policy_proposals_tbody_html : List(PolicyProposalRow) -> Str
    render_policy_proposals_tbody_html = |proposals| {
        rows =
            if proposals.len() == 0 {
                [
                    Html.tr(
                        [],
                        [
                            Html.td(
                                [Attr.colspan(5), Attr.class("text-muted")],
                                [
                                    Html.text("No policy proposals submitted yet — click "),
                                    Html.strong([], [Html.text("Propose for SoD Approval")]),
                                    Html.text(" above."),
                                ],
                            ),
                        ],
                    ),
                ]
            } else {
                proposals
                |> List.map(|p| {
                    status_pill =
                        if p.status == "approved" {
                            Html.span([Attr.class("pill pill-success mono")], [Html.text("HOT-RELOADED (v${p.applied_generation.to_str()})")])
                        } else if p.status == "rolled_back" {
                            Html.span([Attr.class("pill mono")], [Html.text("ROLLED BACK (v${p.applied_generation.to_str()})")])
                        } else if p.status == "rejected" {
                            Html.span([Attr.class("pill pill-danger mono")], [Html.text("REJECTED")])
                        } else {
                            Html.span([Attr.class("pill pill-warning mono")], [Html.text("PENDING SOD")])
                        }

                    diff_btn = Html.button(
                        [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("prop-diff", p.id)],
                        [Html.text("Inspect Diff")],
                    )

                    actions_children =
                        if p.status == "pending" {
                            [
                                diff_btn,
                                Html.button(
                                    [
                                        Attr.type_("button"),
                                        Attr.class("btn btn-sm"),
                                        Attr.data("prop-approve", p.id),
                                        Attr.data("approver", p.proposer),
                                    ],
                                    [Html.text("Test Self-Approve (${p.proposer})")],
                                ),
                                Html.button(
                                    [
                                        Attr.type_("button"),
                                        Attr.class("btn btn-sm btn-primary"),
                                        Attr.data("prop-approve", p.id),
                                        Attr.data("approver", p.second_governor),
                                    ],
                                    [Html.text("Approve & Hot-Reload (${p.second_governor})")],
                                ),
                                Html.button(
                                    [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("prop-reject", p.id)],
                                    [Html.text("Reject")],
                                ),
                            ]
                        } else if p.status == "approved" {
                            [
                                diff_btn,
                                Html.span(
                                    [Attr.class("text-muted mono"), Attr.style("font-size", "11px")],
                                    [Html.text("approved by ${if p.approved_by == "" { "—" } else { p.approved_by }}")],
                                ),
                                Html.button(
                                    [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("prop-rollback", p.id)],
                                    [Html.text("Rollback")],
                                ),
                            ]
                        } else if p.status == "rejected" {
                            [
                                diff_btn,
                                Html.span(
                                    [Attr.class("text-muted mono"), Attr.style("font-size", "11px")],
                                    [Html.text("rejected by ${if p.rejected_by == "" { "—" } else { p.rejected_by }}")],
                                ),
                            ]
                        } else {
                            [
                                diff_btn,
                                Html.span(
                                    [Attr.class("text-muted mono"), Attr.style("font-size", "11px")],
                                    [Html.text("rolled back by ${if p.rolled_back_by == "" { "—" } else { p.rolled_back_by }}")],
                                ),
                            ]
                        }

                    main_row = Html.keyed(
                        "tr",
                        "prop-${p.id}",
                        [Attr.data("proposal-row", p.id), Attr.data("proposal-status", p.status)],
                        [
                            Html.td([Attr.class("mono")], [Html.strong([], [Html.text(p.id)])]),
                            Html.td([Attr.class("mono")], [Html.text("${p.slice_id} (${p.policy_count.to_str()} rules)")]),
                            Html.td([Attr.class("mono")], [Html.text(p.proposer)]),
                            Html.td([], [status_pill]),
                            Html.td([], [Html.div([Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")], actions_children)]),
                        ],
                    )
                    diff_row = Html.keyed(
                        "tr",
                        "prop-diff-${p.id}",
                        [Attr.id("prop-diff-row-${p.id}"), Attr.hidden(True)],
                        [Html.td([Attr.colspan(5), Attr.style("background", "var(--surface-subtle,#f8fafc)"), Attr.style("padding", "10px 12px")], [])],
                    )
                    Html.fragment([main_row, diff_row])
                })
            }
        Html.to_html(Html.tbody([Attr.id("policy-proposals-body"), Attr.data("policy-proposals-roc-ssr", "true")], rows))
    }

    obo_delegations_rows_vnodes : List(OboDelegationRow) -> List(Html.VNode({}))
    obo_delegations_rows_vnodes = |rows| {
        if rows.len() == 0 {
            [Html.tr([], [Html.td([Attr.colspan(6), Attr.class("text-muted")], [Html.text("No OBO agent delegations registered in this portal.")])])]
        } else {
            rows
            |> List.map(|r|
                Html.keyed(
                    "tr",
                    "obo-${r.delegation_id}",
                    [],
                    [
                        Html.td([Attr.class("mono")], [Html.strong([], [Html.text(r.delegation_id)])]),
                        Html.td([Attr.class("mono")], [Html.text(r.agent_label)]),
                        Html.td([Attr.class("mono")], [Html.text(r.subject_label)]),
                        Html.td([Attr.class("mono")], [Html.text(r.role_badge)]),
                        Html.td([], [Html.span([Attr.id("agent-obo-status"), Attr.class(r.status_pill_class)], [Html.text(r.status_text)])]),
                        Html.td(
                            [],
                            [
                                Html.button(
                                    [
                                        Attr.type_("button"),
                                        Attr.id("btn-agent-toggle-obo"),
                                        Attr.class("btn btn-sm"),
                                        Attr.data("delegation", r.delegation_id),
                                        Attr.data("revoked", r.revoked_str),
                                    ],
                                    [Html.text(r.toggle_label)],
                                ),
                            ],
                        ),
                    ],
                )
            )
        }
    }

    render_obo_delegations_rows_html : List(OboDelegationRow) -> Str
    render_obo_delegations_rows_html = |rows|
        Html.to_html(Html.fragment(obo_delegations_rows_vnodes(rows)))

    mcp_fragment_url : McpCatalogState, Str, Str -> Str
    mcp_fragment_url = |st, mode, query| {
        with_m =
            if mode == "all" or mode == "" {
                st.fragment_base
            } else {
                "${st.fragment_base}&mode=${mode}"
            }
        if query == "" {
            with_m
        } else {
            "${with_m}&q=${query}"
        }
    }

    matches_mcp_mode : McpToolRow, Str -> Bool
    matches_mcp_mode = |t, mode|
        if mode == "hitl" {
            t.require_human_approval
        } else if mode == "autonomous" {
            t.allow_autonomous
        } else if mode == "obo" {
            !t.allow_autonomous
        } else {
            True
        }

    filter_mcp_tools : List(McpToolRow), McpCatalogState -> List(McpToolRow)
    filter_mcp_tools = |tools, st|
        tools
        |> List.keep_if(|t| matches_mcp_mode(t, st.mode) and matches_query_terms(t.search_hay, st.query_lower))

    render_mcp_mode_btn : McpCatalogState, Str, Str -> Html.VNode({})
    render_mcp_mode_btn = |st, key, label| {
        is_act =
            if key == "all" {
                st.mode == "all" or st.mode == ""
            } else {
                st.mode == key
            }
        Html.button(
            [
                Attr.type_("button"),
                Attr.class(if is_act { "portico-wf-filter-btn is-active" } else { "portico-wf-filter-btn" }),
                Attr.data("mcp-mode-filter", key),
                Attr.aria_pressed(is_act),
                Attr.hm_get(mcp_fragment_url(st, key, st.query)),
                Attr.hm_target("#mcp-catalog-region"),
                Attr.hm_swap("morph"),
            ],
            [Html.text(label)],
        )
    }

    mcp_catalog_region_vnode : List(McpToolRow), McpCatalogState -> Html.VNode({})
    mcp_catalog_region_vnode = |tools, st| {
        filtered = filter_mcp_tools(tools, st)
        total_cnt = tools.len()
        vis_cnt = filtered.len()
        count_label =
            if vis_cnt == 1 {
                "1 tool"
            } else {
                "${vis_cnt.to_str()} tools"
            }

        row_nodes =
            if vis_cnt == 0 {
                [
                    Html.tr(
                        [Attr.data("mcp-catalog-empty", "true")],
                        [
                            Html.td(
                                [Attr.colspan(6), Attr.class("text-muted")],
                                [
                                    Html.div(
                                        [Attr.class("w-row"), Attr.style("gap", "10px"), Attr.style("align-items", "center")],
                                        [
                                            Html.span([], [Html.text("No MCP tools match the active filter.")]),
                                            if total_cnt > 0 {
                                                Html.button(
                                                    [
                                                        Attr.type_("button"),
                                                        Attr.class("btn btn-sm"),
                                                        Attr.data("mcp-catalog-reset", "true"),
                                                        Attr.hm_get(mcp_fragment_url(st, "all", "")),
                                                        Attr.hm_target("#mcp-catalog-region"),
                                                        Attr.hm_swap("morph"),
                                                    ],
                                                    [Html.text("Reset Tool Filters")],
                                                )
                                            } else {
                                                Html.none({})
                                            },
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ]
            } else {
                filtered
                |> List.map(|t|
                    Html.keyed(
                        "tr",
                        "mcp-${t.name}",
                        [Attr.data("mcp-tool-row", t.name)],
                        [
                            Html.td([Attr.class("mono")], [Html.strong([], [Html.text(t.name)])]),
                            Html.td([Attr.class("mono")], [Html.text(if t.slice_id == "" { "—" } else { t.slice_id })]),
                            Html.td([Attr.class("mono")], [Html.text(t.action)]),
                            Html.td(
                                [],
                                [
                                    if t.require_human_approval {
                                        Html.span([Attr.class("pill pill-warning mono")], [Html.text("HITL REQUIRED")])
                                    } else {
                                        Html.span([Attr.class("pill mono")], [Html.text("Standard")])
                                    },
                                ],
                            ),
                            Html.td(
                                [],
                                [
                                    if t.allow_autonomous {
                                        Html.span([Attr.class("pill pill-success mono")], [Html.text("Allowed")])
                                    } else {
                                        Html.span([Attr.class("pill mono")], [Html.text("OBO Only")])
                                    },
                                ],
                            ),
                            Html.td(
                                [],
                                [
                                    Html.button(
                                        [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("pick-tool", t.name)],
                                        [Html.text("Load")],
                                    ),
                                ],
                            ),
                        ],
                    )
                )
            }

        Html.keyed(
            "div",
            "mcp-catalog-region",
                [
                    Attr.id("mcp-catalog-region"),
                    Attr.class("w-card w-stack"),
                    Attr.data("agents-panel", "catalog"),
                    Attr.data("mcp-catalog-roc-ssr", "true"),
                    Attr.style("padding", "14px"),
                ],
                [
                    Html.div(
                        [Attr.class("w-row"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap"), Attr.style("align-items", "center")],
                        [
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("gap", "8px")],
                                [
                                    Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Manifest-Derived MCP Tool Catalog")]),
                                    Html.span([Attr.id("mcp-catalog-count"), Attr.class("pill pill-primary mono")], [Html.text(count_label)]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-wf-filter-bar"), Attr.role("group"), Attr.aria_label("Filter MCP tools")],
                                [
                                    Html.input(
                                        [
                                            Attr.id("mcp-catalog-search"),
                                            Attr.type_("search"),
                                            Attr.name("q"),
                                            Attr.class("portico-wf-control"),
                                            Attr.style("max-width", "200px"),
                                            Attr.style("padding", "4px 10px"),
                                            Attr.style("font-size", "12px"),
                                            Attr.placeholder("Search tools, capabilities, actions…"),
                                            Attr.aria_label("Search MCP tools"),
                                            Attr.value(st.query),
                                            Attr.hm_get(mcp_fragment_url(st, st.mode, "")),
                                            Attr.hm_target("#mcp-catalog-region"),
                                            Attr.hm_swap("morph"),
                                            Attr.hm_trigger("input delay:120ms, search"),
                                        ],
                                        [],
                                    ),
                                    render_mcp_mode_btn(st, "all", "All (${total_cnt.to_str()})"),
                                    render_mcp_mode_btn(st, "hitl", "HITL Required"),
                                    render_mcp_mode_btn(st, "autonomous", "Autonomous"),
                                    render_mcp_mode_btn(st, "obo", "OBO Only"),
                                ],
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
                                                    Html.th([], [Html.text("Tool Name")]),
                                                    Html.th([], [Html.text("Capability")]),
                                                    Html.th([], [Html.text("Policy Action")]),
                                                    Html.th([], [Html.text("HITL Gate")]),
                                                    Html.th([], [Html.text("Autonomous Agent")]),
                                                    Html.th([], [Html.text("Select")]),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.tbody([Attr.id("mcp-catalog-body")], row_nodes),
                                ],
                            ),
                        ],
                    ),
                ],
            )
    }

    render_mcp_catalog_region_html : List(McpToolRow), McpCatalogState -> Str
    render_mcp_catalog_region_html = |tools, st|
        Html.to_html(mcp_catalog_region_vnode(tools, st))

    # -------------------------------------------------------------------------
    # Governor Waiting Rail & Notifications Center Items
    # -------------------------------------------------------------------------

    NotificationItemRow : {
        id : Str,
        severity_pill : Str,
        severity_label : Str,
        category : Str,
        title : Str,
        body : Str,
        href : Str,
        time_label : Str,
    }

    render_waiting_rail_html : List(NotificationItemRow) -> Str
    render_waiting_rail_html = |items| {
        children =
            if items.len() == 0 {
                [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("All governance queues clear.")])]
            } else {
                items
                |> List.map(|n|
                    Html.keyed(
                        "a",
                        "wait-${n.id}",
                        [
                            Attr.class("portico-notif-item"),
                            Attr.href(n.href),
                            Attr.style("display", "block"),
                            Attr.style("text-decoration", "none"),
                            Attr.style("padding", "8px"),
                            Attr.style("border", "1px solid var(--border-subtle,#e2e8f0)"),
                            Attr.style("border-radius", "6px"),
                        ],
                        [
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("margin-bottom", "3px")],
                                [
                                    Html.span([Attr.class("pill ${n.severity_pill} mono"), Attr.style("font-size", "9.5px")], [Html.text(n.severity_label)]),
                                    Html.span([Attr.class("text-muted mono"), Attr.style("font-size", "10px")], [Html.text(n.category)]),
                                ],
                            ),
                            Html.div([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text(n.title)]),
                            Html.div([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("margin-top", "2px")], [Html.text(n.body)]),
                        ],
                    )
                )
            }
        Html.to_html(
            Html.div(
                [
                    Attr.id("ops-waiting-list"),
                    Attr.class("w-stack"),
                    Attr.style("gap", "8px"),
                    Attr.data("ops-waiting-roc-ssr", "true"),
                ],
                children,
            ),
        )
    }

    StagedDraftLink : {
        slice_id : Str,
        href : Str,
        critical_findings : U64,
        is_current : Bool,
    }

    StagedDraftBannerModel : {
        slice_id : Str,
        contract_id : Str,
        contract_label : Str,
        ver_suffix : Str,
        dataset_id : Str,
        findings_pill_class : Str,
        findings_label : Str,
        summary : Str,
        contract_href : Str,
        other_drafts : List(StagedDraftLink),
    }

    staged_policy_draft_banner_vnode : StagedDraftBannerModel -> Html.VNode({})
    staged_policy_draft_banner_vnode = |b| {
        dataset_badge =
            if b.dataset_id == "" {
                Html.none({})
            } else {
                Html.span([Attr.class("pill mono")], [Html.text("dataset: ${b.dataset_id}")])
            }
        contract_link =
            if b.contract_href == "" {
                Html.none({})
            } else {
                Html.a([Attr.class("btn btn-sm"), Attr.href(b.contract_href)], [Html.text("Inspect Contract")])
            }
        summary_node =
            if b.summary == "" {
                Html.none({})
            } else {
                Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text(b.summary)])
            }
        switcher_node =
            if b.other_drafts.len() <= 1 {
                Html.none({})
            } else {
                links =
                    b.other_drafts
                    |> List.map(|item|
                        Html.a(
                            [
                                Attr.class(if item.is_current { "btn btn-sm btn-primary" } else { "btn btn-sm" }),
                                Attr.href(item.href),
                                Attr.data("staged-draft-link", item.slice_id),
                            ],
                            [Html.text("${item.slice_id} (${item.critical_findings.to_str()} critical)")],
                        )
                    )
                Html.div(
                    [
                        Attr.class("w-inline"),
                        Attr.style("flex-wrap", "wrap"),
                        Attr.style("gap", "6px"),
                        Attr.style("padding-top", "6px"),
                        Attr.style("border-top", "1px solid var(--border-subtle,#e2e8f0)"),
                    ],
                    [
                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px")], [Html.text("Staged Drafts (${b.other_drafts.len().to_str()}):")]),
                        Html.fragment(links),
                    ],
                )
            }
        Html.div(
            [
                Attr.id("portico-staged-policy-draft-banner"),
                    Attr.class("w-card w-stack"),
                    Attr.data("staged-policy-draft", "true"),
                    Attr.data("staged-slice", b.slice_id),
                    Attr.data("staged-contract", b.contract_id),
                    Attr.style("padding", "12px 14px"),
                    Attr.style("border-left", "4px solid var(--warning-500,#d97706)"),
                    Attr.style("background", "var(--surface-subtle,#fffbeb)"),
                    Attr.style("gap", "8px"),
                ],
                [
                    Html.div(
                        [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                        [
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                [
                                    Html.span([Attr.class("pill pill-warning mono")], [Html.text("STAGED CONTRACT DRIFT DRAFT")]),
                                    Html.span(
                                        [Attr.class("mono"), Attr.style("font-size", "12px")],
                                        [
                                            Html.text("STAGED CONTRACT DRIFT DRAFT · capability: "),
                                            Html.strong([], [Html.text(b.slice_id)]),
                                            Html.text(" · contract: "),
                                            Html.code([], [Html.text("${b.contract_label}${b.ver_suffix}")]),
                                        ],
                                    ),
                                    dataset_badge,
                                    Html.span([Attr.class(b.findings_pill_class)], [Html.text(b.findings_label)]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                [
                                    contract_link,
                                    Html.button(
                                        [
                                            Attr.type_("button"),
                                            Attr.id("btn-dismiss-staged-draft"),
                                            Attr.class("btn btn-sm"),
                                            Attr.data("dismiss-staged-draft", b.slice_id),
                                        ],
                                        [Html.text("Dismiss Draft")],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    summary_node,
                    switcher_node,
                ],
            )
    }

    render_staged_policy_draft_banner_html : StagedDraftBannerModel -> Str
    render_staged_policy_draft_banner_html = |b|
        Html.to_html(staged_policy_draft_banner_vnode(b))

    NotifPopoverItem : {
        id : Str,
        category : Str,
        severity_pill : Str,
        title : Str,
        body : Str,
        href : Str,
        unread : Bool,
    }

    render_notif_popover_list_html : List(NotifPopoverItem) -> Str
    render_notif_popover_list_html = |items| {
        children =
            if items.len() == 0 {
                [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px"), Attr.style("padding", "10px 2px")], [Html.text("All clear — no notifications in this category.")])]
            } else {
                items
                |> List.map(|it|
                    Html.keyed(
                        "div",
                        "np-${it.id}",
                        [
                            Attr.class(if it.unread { "portico-notif-item is-unread" } else { "portico-notif-item" }),
                            Attr.data("notif-id", it.id),
                        ],
                        [
                            Html.div(
                                [Attr.class("w-row"), Attr.style("gap", "6px")],
                                [
                                    Html.span([Attr.class("pill ${it.severity_pill} mono"), Attr.style("font-size", "10px")], [Html.text(it.category)]),
                                    if it.unread {
                                        Html.span([Attr.class("pill pill-accent mono"), Attr.style("font-size", "9px")], [Html.text("UNREAD")])
                                    } else {
                                        Html.none({})
                                    },
                                ],
                            ),
                            Html.strong([Attr.style("font-size", "12.5px")], [Html.text(it.title)]),
                            Html.div([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text(it.body)]),
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("margin-top", "2px")],
                                [
                                    Html.a([Attr.class("btn btn-sm btn-primary"), Attr.href(it.href), Attr.data("notif-open", it.id)], [Html.text("Open")]),
                                    if it.unread {
                                        Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("notif-read", it.id)], [Html.text("Mark read")])
                                    } else {
                                        Html.none({})
                                    },
                                ],
                            ),
                        ],
                    )
                )
            }
        Html.to_html(Html.div([Attr.id("portico-notif-list"), Attr.class("portico-notif-list"), Attr.data("notif-roc-ssr", "true")], children))
    }

    DraftSimInvalidModel : {
        slice_id : Str,
        stage : Str,
        stage_upper : Str,
        error_msg : Str,
    }

    render_draft_sim_invalid_html : DraftSimInvalidModel -> Str
    render_draft_sim_invalid_html = |m|
        Html.to_html(
            Html.div(
                [
                    Attr.id("draft-sim-result"),
                    Attr.class("w-stack"),
                    Attr.style("gap", "8px"),
                    Attr.data("policy-sim-roc-ssr", "true"),
                ],
                [
                    Html.div(
                        [Attr.class("w-inline"), Attr.data("draft-status", "invalid"), Attr.data("draft-stage", m.stage)],
                        [
                            Html.span([Attr.class("pill pill-danger mono")], [Html.text("BLOCKED · ${m.stage_upper}")]),
                            Html.span([Attr.class("mono")], [Html.text("capability=${m.slice_id}")]),
                        ],
                    ),
                    Html.div([Attr.class("mono"), Attr.style("font-size", "12px"), Attr.style("color", "#b91c1c")], [Html.text(m.error_msg)]),
                ],
            )
        )

    DraftSimValidModel : {
        slice_id : Str,
        draft_policy_count : U64,
        has_impact : Bool,
        dep_decision_upper : Str,
        drf_decision_upper : Str,
        dep_rules : Str,
        dep_rls : Str,
        dep_cls_dropped : Str,
        drf_rules : Str,
        drf_rls : Str,
        drf_cls_dropped : Str,
        cls_newly_exposed : Str,
        cls_newly_hidden : Str,
        rls_removed : Str,
        rules_removed : Str,
    }

    render_draft_sim_valid_html : DraftSimValidModel -> Str
    render_draft_sim_valid_html = |m| {
        badge_cls = if m.has_impact { "pill pill-warning mono" } else { "pill pill-success mono" }
        badge_txt = if m.has_impact { "IMPACT DETECTED" } else { "NO BEHAVIORAL CHANGE" }
        draft_border = if m.has_impact { "#f59e0b" } else { "var(--border-subtle,#e2e8f0)" }
        Html.to_html(
            Html.div(
                [
                    Attr.id("draft-sim-result"),
                    Attr.class("w-stack"),
                    Attr.style("gap", "8px"),
                    Attr.data("policy-sim-roc-ssr", "true"),
                ],
                [
                    Html.div(
                        [
                            Attr.class("w-inline"),
                            Attr.style("flex-wrap", "wrap"),
                            Attr.style("gap", "8px"),
                            Attr.data("draft-status", "valid"),
                            Attr.data("draft-impact", if m.has_impact { "true" } else { "false" }),
                        ],
                        [
                            Html.span([Attr.class(badge_cls)], [Html.text(badge_txt)]),
                            Html.span([Attr.class("pill pill-success mono")], [Html.text("NAMESPACE VALID · ${m.slice_id} (${m.draft_policy_count.to_str()} rules)")]),
                            Html.span([Attr.class("mono")], [Html.text("Deployed: "), Html.strong([], [Html.text(m.dep_decision_upper)]), Html.text(" → Draft: "), Html.strong([], [Html.text(m.drf_decision_upper)])]),
                        ],
                    ),
                    Html.div(
                        [Attr.style("display", "grid"), Attr.style("grid-template-columns", "1fr 1fr"), Attr.style("gap", "10px"), Attr.style("font-size", "12px")],
                        [
                            Html.div(
                                [Attr.class("w-card"), Attr.style("padding", "10px"), Attr.style("background", "#fff")],
                                [
                                    Html.div([Attr.class("mono"), Attr.style("font-weight", "700"), Attr.style("margin-bottom", "4px")], [Html.text("DEPLOYED (${m.dep_decision_upper})")]),
                                    Html.div([], [Html.strong([], [Html.text("Rules:")]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text(m.dep_rules)])]),
                                    Html.div([], [Html.strong([], [Html.text("RLS:")]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text(m.dep_rls)])]),
                                    Html.div([], [Html.strong([], [Html.text("CLS Dropped:")]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text(m.dep_cls_dropped)])]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("w-card"), Attr.style("padding", "10px"), Attr.style("background", "#fff"), Attr.style("border-color", draft_border)],
                                [
                                    Html.div([Attr.class("mono"), Attr.style("font-weight", "700"), Attr.style("margin-bottom", "4px")], [Html.text("DRAFT (${m.drf_decision_upper})")]),
                                    Html.div([], [Html.strong([], [Html.text("Rules:")]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text(m.drf_rules)])]),
                                    Html.div([], [Html.strong([], [Html.text("RLS:")]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text(m.drf_rls)])]),
                                    Html.div([], [Html.strong([], [Html.text("CLS Dropped:")]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text(m.drf_cls_dropped)])]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-inline mono"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px"), Attr.style("font-size", "11px")],
                        [
                            Html.span([Attr.data("diff-exposed", "true")], [Html.strong([], [Html.text("CLS Newly Exposed:")]), Html.text(" ${m.cls_newly_exposed}")]),
                            Html.span([], [Html.text("· "), Html.strong([], [Html.text("CLS Newly Hidden:")]), Html.text(" ${m.cls_newly_hidden}")]),
                            Html.span([], [Html.text("· "), Html.strong([], [Html.text("RLS Removed:")]), Html.text(" ${m.rls_removed}")]),
                            Html.span([], [Html.text("· "), Html.strong([], [Html.text("Rules Removed:")]), Html.text(" ${m.rules_removed}")]),
                        ],
                    ),
                ],
            )
        )
    }
    SelectOptItem : {
        value : Str,
        label : Str,
        selected : Bool,
    }

    PresetButtonItem : {
        id : Str,
        label : Str,
    }

    PoliciesConsoleModel : {
        principal_slug : Str,
        total_policies : U64,
        slice_count : U64,
        has_staged_draft : Bool,
        staged_draft : StagedDraftBannerModel,
        sim_presets : List(PresetButtonItem),
        sim_principal_options : List(SelectOptItem),
        default_action : Str,
        default_resource : Str,
        default_columns : Str,
        draft_slice_options : List(SelectOptItem),
        default_draft_cedar : Str,
        slices : List(PolicySliceCard),
    }

    AgentsConsoleModel : {
        principal_slug : Str,
        primary_delegation : Str,
        obo_revoked : Bool,
        obo_rows : List(OboDelegationRow),
        total_mcp_tools : U64,
        mcp_presets : List(PresetButtonItem),
        mcp_principal_options : List(SelectOptItem),
        mcp_tool_options : List(SelectOptItem),
        default_mcp_args : Str,
        mcp_tools : List(McpToolRow),
        mcp_catalog_state : McpCatalogState,
    }

    console_tab_btn : Str, Str, Str, Bool -> Html.VNode({})
    console_tab_btn = |data_key, tab_id, label, is_active|
        Html.button(
            [
                Attr.type_("button"),
                Attr.role("tab"),
                Attr.class(if is_active { "portico-ws-tab is-active" } else { "portico-ws-tab" }),
                Attr.attr("aria-selected", if is_active { "true" } else { "false" }),
                Attr.data(data_key, tab_id),
            ],
            [Html.text(label)],
        )

    render_policies_console_html : PoliciesConsoleModel -> Str
    render_policies_console_html = |m| {
        p = m.principal_slug

        staged_banner_node =
            if m.has_staged_draft {
                staged_policy_draft_banner_vnode(m.staged_draft)
            } else {
                Html.none({})
            }

        preset_strip_node =
            if m.sim_presets.len() == 0 {
                Html.none({})
            } else {
                btns =
                    m.sim_presets
                    |> List.map(|pr|
                        Html.button(
                            [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("sim-preset", pr.id)],
                            [Html.text(pr.label)],
                        )
                    )
                Html.div(
                    [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                    [
                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Presets:")]),
                        Html.fragment(btns),
                    ],
                )
            }

        principal_opt_nodes =
            m.sim_principal_options
            |> List.map(|o| Html.option([Attr.value(o.value), Attr.selected(o.selected)], [Html.text(o.label)]))

        slice_opt_nodes =
            m.draft_slice_options
            |> List.map(|o| Html.option([Attr.value(o.value), Attr.selected(o.selected)], [Html.text(o.label)]))

        Html.to_html(
            Html.section(
                [
                    Attr.id("portico-policy-playground"),
                    Attr.class("portico-card w-stack"),
                    Attr.data("principal", p),
                    Attr.data("policies-console-roc-ssr", "true"),
                ],
                [
                    Html.header(
                        [
                            Attr.class("portico-catalog-header-bar portico-page-header-bar"),
                            Attr.aria_label("Cedar Policy Playground Overview"),
                            Attr.title("Simulate access decisions, test draft changes, and promote approved policies across all ${m.slice_count.to_str()} platform capabilities."),
                        ],
                        [
                            Html.div(
                                [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                                [
                                    Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text("Cedar Policy Playground & SoD Promotion")]),
                                    Html.div(
                                        [Attr.class("portico-catalog-stats portico-page-stats")],
                                        [
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.strong([Attr.id("policies-kpi-total"), Attr.class("mono")], [Html.text(m.total_policies.to_str())]),
                                                Html.span([Attr.id("policies-total-pill")], [Html.text(" Cedar rules")]),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.strong([Attr.class("mono")], [Html.text(m.slice_count.to_str())]),
                                                Html.text(" capabilities"),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.text("gen "),
                                                Html.strong([Attr.id("policies-kpi-gen"), Attr.class("mono")], [Html.text("v1")]),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.strong([Attr.id("policies-kpi-pending"), Attr.class("mono")], [Html.text("0")]),
                                                Html.text(" pending SoD"),
                                            ]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                                [
                                    Html.a([Attr.class("btn btn-sm"), Attr.href("/api/policies?principal=${p}"), Attr.attr("target", "_blank"), Attr.attr("rel", "noopener")], [Html.text("Raw JSON")]),
                                ],
                            ),
                        ],
                    ),
                    staged_banner_node,
                    Html.div(
                        [Attr.id("policies-subtabs"), Attr.class("portico-ws-top-row"), Attr.role("tablist"), Attr.aria_label("Policies Console Sections")],
                        [
                            Html.div(
                                [Attr.class("portico-ws-tabs")],
                                [
                                    console_tab_btn("policies-tab", "overview", "Overview", True),
                                    console_tab_btn("policies-tab", "sim", "What-If Simulator", False),
                                    console_tab_btn("policies-tab", "draft", "Draft Diff & Propose", False),
                                    console_tab_btn("policies-tab", "proposals", "SoD Queue", False),
                                    console_tab_btn("policies-tab", "slices", "Active Capabilities", False),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-card w-stack"), Attr.data("policies-panel", "sim"), Attr.style("padding", "14px"), Attr.style("background", "var(--surface-subtle,#f8fafc)")],
                        [
                            preset_strip_node,
                            Html.form(
                                [Attr.id("portico-policy-sim-form"), Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "10px"), Attr.style("align-items", "flex-end")],
                                [
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("Principal")]),
                                            Html.select([Attr.id("sim-principal"), Attr.class("input"), Attr.style("height", "30px"), Attr.style("font-size", "12px")], principal_opt_nodes),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("Cedar Action")]),
                                            Html.input([Attr.id("sim-action"), Attr.type_("text"), Attr.value(m.default_action), Attr.class("input mono"), Attr.style("height", "30px"), Attr.style("width", "185px"), Attr.style("font-size", "12px")], []),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("Resource Dataset")]),
                                            Html.input([Attr.id("sim-resource"), Attr.type_("text"), Attr.value(m.default_resource), Attr.class("input mono"), Attr.style("height", "30px"), Attr.style("width", "185px"), Attr.style("font-size", "12px")], []),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("Requested Columns (CSV)")]),
                                            Html.input([Attr.id("sim-columns"), Attr.type_("text"), Attr.value(m.default_columns), Attr.class("input mono"), Attr.style("height", "30px"), Attr.style("width", "260px"), Attr.style("font-size", "12px")], []),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("font-size", "12px"), Attr.style("height", "30px")],
                                        [
                                            Html.input([Attr.id("sim-revoked"), Attr.type_("checkbox")], []),
                                            Html.span([], [Html.text("Simulate OBO Revoked")]),
                                        ],
                                    ),
                                    Html.button([Attr.type_("submit"), Attr.id("btn-simulate-policy"), Attr.class("btn btn-sm btn-primary"), Attr.style("height", "30px")], [Html.text("Evaluate Policy")]),
                                ],
                            ),
                            Html.div(
                                [Attr.id("policy-sim-result"), Attr.class("w-card w-stack"), Attr.style("padding", "12px"), Attr.style("background", "#fff")],
                                [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Click "), Html.strong([], [Html.text("Evaluate Policy")]), Html.text(" or choose a preset to run live Cedar RLS/CLS/OBO evaluation.")])],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.id("portico-draft-sandbox"), Attr.data("policies-panel", "draft"), Attr.class("w-card w-stack"), Attr.style("padding", "14px"), Attr.style("border-left", "4px solid var(--color-primary,#0369a1)")],
                        [
                            Html.div(
                                [Attr.class("w-row")],
                                [
                                    Html.div(
                                        [],
                                        [
                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Draft Policy Sandbox & Side-by-Side Impact Diff")]),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Draft and validate policy changes for a capability, and compare Deployed vs. Draft impact before proposing changes.")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                        [
                                            Html.select([Attr.id("draft-slice-select"), Attr.class("input mono"), Attr.style("height", "28px"), Attr.style("font-size", "12px")], slice_opt_nodes),
                                            Html.button([Attr.type_("button"), Attr.id("btn-draft-demo-expose"), Attr.class("btn btn-sm")], [Html.text("Demo: Relax CLS Rule")]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-draft-demo-violation"), Attr.class("btn btn-sm")], [Html.text("Demo: Cross-Capability Breach")]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-simulate-draft"), Attr.class("btn btn-sm btn-primary")], [Html.text("Simulate Draft vs. Deployed")]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-propose-draft"), Attr.class("btn btn-sm")], [Html.text("Propose for SoD Approval")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.node(
                                "textarea",
                                [
                                    Attr.id("draft-cedar-editor"),
                                    Attr.attr("rows", "10"),
                                    Attr.class("mono"),
                                    Attr.style("width", "100%"),
                                    Attr.style("padding", "10px"),
                                    Attr.style("background", "#0f172a"),
                                    Attr.style("color", "#e2e8f0"),
                                    Attr.style("border", "1px solid #334155"),
                                    Attr.style("border-radius", "6px"),
                                    Attr.style("font-size", "12px"),
                                    Attr.style("line-height", "1.45"),
                                    Attr.style("resize", "vertical"),
                                ],
                                [Html.text(m.default_draft_cedar)],
                            ),
                            Html.div(
                                [Attr.id("draft-diff-result"), Attr.class("w-card w-stack"), Attr.style("padding", "12px"), Attr.style("background", "var(--surface-subtle,#f8fafc)")],
                                [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Edit the draft above and click "), Html.strong([], [Html.text("Simulate Draft vs. Deployed")]), Html.text(" to compute the exact RLS/CLS/Decision delta.")])],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.id("portico-policy-proposals"), Attr.data("policies-panel", "proposals"), Attr.class("w-card w-stack"), Attr.style("padding", "14px")],
                        [
                            Html.div(
                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                [
                                    Html.div(
                                        [],
                                        [
                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Policy Promotion Queue (Separation of Duties)")]),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Proposals require a "), Html.strong([], [Html.text("different")]), Html.text(" Governor to review and approve (Separation of Duties). Approved rules take effect immediately and are recorded in the immutable Audit Ledger.")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-inline")],
                                        [
                                            Html.span([Attr.id("policy-live-gen"), Attr.class("pill pill-primary mono")], [Html.text("live gen: v1")]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-refresh-proposals"), Attr.class("btn btn-sm")], [Html.text("Refresh Queue")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div([Attr.id("proposal-status-banner"), Attr.hidden(True), Attr.class("w-inline"), Attr.style("padding", "8px 10px"), Attr.style("border-radius", "6px"), Attr.style("font-size", "12px")], []),
                            Html.div(
                                [Attr.class("portico-table-wrap")],
                                [
                                    Html.table(
                                        [Attr.class("portico-table portico-table-compact")],
                                        [
                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Proposal")]), Html.th([], [Html.text("Capability")]), Html.th([], [Html.text("Proposer")]), Html.th([], [Html.text("Status")]), Html.th([], [Html.text("SoD Approval Actions")])])]),
                                            Html.tbody(
                                                [Attr.id("policy-proposals-body"), Attr.data("policy-proposals-roc-ssr", "true")],
                                                [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("No policy proposals submitted yet — click "), Html.strong([], [Html.text("Propose for SoD Approval")]), Html.text(" above.")])])],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-stack"), Attr.data("policies-panel", "slices"), Attr.style("gap", "10px")],
                        [
                            Html.h3([Attr.style("margin", "4px 0 0"), Attr.style("font-size", "14px")], [Html.text("Active Policies by Capability (${m.slice_count.to_str()} Capabilities)")]),
                            policy_slice_cards_vnode(m.slices),
                        ],
                    ),
                ],
            )
        )
    }

    render_agents_console_html : AgentsConsoleModel -> Str
    render_agents_console_html = |m| {
        p = m.principal_slug
        rev_str = if m.obo_revoked { "true" } else { "false" }
        kpi_obo_color = if m.obo_revoked { "#b91c1c" } else { "#15803d" }
        kpi_obo_word = if m.obo_revoked { "REVOKED" } else { "ACTIVE" }

        preset_btns =
            m.mcp_presets
            |> List.map(|pr|
                Html.button(
                    [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("mcp-preset", pr.id)],
                    [Html.text(pr.label)],
                )
            )

        principal_opts =
            m.mcp_principal_options
            |> List.map(|o| Html.option([Attr.value(o.value), Attr.selected(o.selected)], [Html.text(o.label)]))

        tool_opts =
            if m.mcp_tool_options.len() == 0 {
                [Html.option([Attr.value("")], [Html.text("(no MCP tools registered)")])]
            } else {
                m.mcp_tool_options
                |> List.map(|o| Html.option([Attr.value(o.value), Attr.selected(o.selected)], [Html.text(o.label)]))
            }

        Html.to_html(
            Html.section(
                [
                    Attr.id("portico-agents-console"),
                    Attr.class("portico-card w-stack"),
                    Attr.data("principal", p),
                    Attr.data("delegation", m.primary_delegation),
                    Attr.data("revoked", rev_str),
                    Attr.data("agents-console-roc-ssr", "true"),
                ],
                [
                    Html.header(
                        [
                            Attr.class("portico-catalog-header-bar portico-page-header-bar"),
                            Attr.aria_label("AI Agents Console Overview"),
                            Attr.title("Configure standing 24×7 autonomous mandates, inspect W3C execution traces, manage OBO delegations (Subject ∩ Agent), and test governed MCP tools."),
                        ],
                        [
                            Html.div(
                                [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                                [
                                    Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text("Envoy AI Agents, 24×7 Mandates & Trace Explorer")]),
                                    Html.div(
                                        [Attr.class("portico-catalog-stats portico-page-stats")],
                                        [
                                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([Attr.id("agents-kpi-mandates"), Attr.class("mono")], [Html.text("…")]), Html.text(" mandates")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([Attr.id("agents-kpi-runs"), Attr.class("mono")], [Html.text("…")]), Html.text(" runs")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([Attr.id("agents-kpi-hitl"), Attr.class("mono")], [Html.text("0")]), Html.text(" HITL")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([Attr.class("mono")], [Html.text(m.obo_rows.len().to_str())]), Html.text(" OBO")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.span([Attr.class(if m.obo_revoked { "portico-cat-stat-dot is-critical" } else { "portico-cat-stat-dot is-healthy" }), Attr.attr("aria-hidden", "true")], []),
                                                Html.strong([Attr.id("agents-kpi-status"), Attr.class("mono"), Attr.style("color", kpi_obo_color)], [Html.text(kpi_obo_word)]),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([Attr.id("agents-kpi-tools"), Attr.class("mono")], [Html.text(m.total_mcp_tools.to_str())]), Html.text(" MCP tools")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                                [
                                    Html.a([Attr.class("btn btn-sm"), Attr.href("/api/mcp/tools?principal=${p}"), Attr.attr("target", "_blank"), Attr.attr("rel", "noopener")], [Html.text("Raw MCP Catalog")]),
                                    Html.a([Attr.class("btn btn-sm"), Attr.href("/audit?principal=${p}")], [Html.text("Audit Ledger")]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.id("agents-subtabs"), Attr.class("portico-ws-top-row"), Attr.role("tablist"), Attr.aria_label("Agents Console Sections")],
                        [
                            Html.div(
                                [Attr.class("portico-ws-tabs")],
                                [
                                    console_tab_btn("agents-tab", "overview", "Overview", True),
                                    console_tab_btn("agents-tab", "mandates", "24×7 Mandates", False),
                                    console_tab_btn("agents-tab", "traces", "Runs & Traces", False),
                                    console_tab_btn("agents-tab", "obo", "OBO Delegations", False),
                                    console_tab_btn("agents-tab", "runner", "MCP Runner", False),
                                    console_tab_btn("agents-tab", "catalog", "Tool Catalog", False),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-card w-stack"), Attr.data("agents-panel", "mandates"), Attr.style("padding", "14px"), Attr.style("gap", "12px")],
                        [
                            Html.div(
                                [Attr.class("w-row")],
                                [
                                    Html.div(
                                        [],
                                        [
                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("24×7 Autonomous Mandates (On-Behalf-Of)")]),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Standing delegated playbooks that run behind the scenes on domain events or schedules, enforcing Cedar OBO bounds, spend budgets, and durable HITL approvals.")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                        [
                                            Html.span([Attr.id("envoy-console-provider-pill"), Attr.class("pill pill-info mono portico-ui-debug")], [Html.text("Anthropic · Ready")]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-envoy-refresh-mandates"), Attr.class("btn btn-sm")], [Html.text("Refresh")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.node(
                                "details",
                                [Attr.class("w-card"), Attr.style("padding", "10px 12px"), Attr.style("background", "var(--surface-subtle,#f8fafc)")],
                                [
                                    Html.node("summary", [Attr.style("cursor", "pointer"), Attr.style("font-weight", "600"), Attr.style("font-size", "12.5px")], [Html.text("+ Create New 24×7 Mandate")]),
                                    Html.form(
                                        [Attr.id("envoy-create-mandate-form"), Attr.class("w-stack"), Attr.style("gap", "10px"), Attr.style("margin-top", "10px")],
                                        [
                                            Html.div(
                                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "10px")],
                                                [
                                                    Html.label([Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px"), Attr.style("flex", "1"), Attr.style("min-width", "200px")], [
                                                        Html.span([Attr.class("text-muted")], [Html.text("Mandate Name")]),
                                                        Html.input([Attr.id("mandate-name-input"), Attr.type_("text"), Attr.class("input"), Attr.placeholder("e.g. Nightly Domain Quality & Metadata Watch"), Attr.attr("required", "required")], []),
                                                    ]),
                                                    Html.label([Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")], [
                                                        Html.span([Attr.class("text-muted")], [Html.text("Domain Scope")]),
                                                        Html.input([Attr.id("mandate-scope-input"), Attr.type_("text"), Attr.class("input mono"), Attr.value("ig"), Attr.style("width", "110px")], []),
                                                    ]),
                                                    Html.label([Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")], [
                                                        Html.span([Attr.class("text-muted")], [Html.text("Trigger")]),
                                                        Html.select([Attr.id("mandate-trigger-select"), Attr.class("input")], [
                                                            Html.option([Attr.value("event_subscription")], [Html.text("Event Subscription (Real-Time)")]),
                                                            Html.option([Attr.value("cron_schedule")], [Html.text("Scheduled (Hourly/Daily)")]),
                                                            Html.option([Attr.value("manual_only")], [Html.text("Manual Run-Now Only")]),
                                                        ]),
                                                    ]),
                                                    Html.label([Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")], [
                                                        Html.span([Attr.class("text-muted")], [Html.text("Autonomy Posture")]),
                                                        Html.select([Attr.id("mandate-autonomy-select"), Attr.class("input")], [
                                                            Html.option([Attr.value("draft_and_propose")], [Html.text("Draft & Propose (Recommended)")]),
                                                            Html.option([Attr.value("observe_only")], [Html.text("Observe & Digest Only")]),
                                                            Html.option([Attr.value("guarded_auto_execute")], [Html.text("Guarded Auto-Execute")]),
                                                        ]),
                                                    ]),
                                                    Html.label([Attr.class("portico-ui-debug"), Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")], [
                                                        Html.span([Attr.class("text-muted")], [Html.text("Model Tier")]),
                                                        Html.select([Attr.id("mandate-model-select"), Attr.class("input")], [
                                                            Html.option([Attr.value("fast")], [Html.text("Fast")]),
                                                            Html.option([Attr.value("standard")], [Html.text("Standard")]),
                                                            Html.option([Attr.value("deep")], [Html.text("Deep")]),
                                                        ]),
                                                    ]),
                                                ],
                                            ),
                                            Html.label([Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")], [
                                                Html.span([Attr.class("text-muted")], [Html.text("Playbook Instructions")]),
                                                Html.node("textarea", [Attr.id("mandate-instructions-input"), Attr.class("input"), Attr.attr("rows", "2"), Attr.placeholder("Describe what Envoy should inspect, draft, escalate, or notify when triggered…")], []),
                                            ]),
                                            Html.div([Attr.class("w-inline")], [
                                                Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Activate 24×7 Mandate")]),
                                            ]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px"), Attr.style("padding", "8px 10px"), Attr.style("background", "var(--bg-subtle,#f8fafc)"), Attr.style("border-radius", "8px"), Attr.style("border", "1px solid var(--border-subtle)")],
                                [
                                    Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Trigger 24×7 Event Reactor:")]),
                                    Html.select([Attr.id("envoy-sim-event-type"), Attr.class("input mono"), Attr.style("height", "28px"), Attr.style("font-size", "11.5px")], [
                                        Html.option([Attr.value("dq.incident.opened")], [Html.text("dq.incident.opened")]),
                                        Html.option([Attr.value("metadata.flagged_unclear")], [Html.text("metadata.flagged_unclear")]),
                                        Html.option([Attr.value("workflow.sla.warning")], [Html.text("workflow.sla.warning")]),
                                        Html.option([Attr.value("contract.drift.detected")], [Html.text("contract.drift.detected")]),
                                        Html.option([Attr.value("qa.question.unanswered_24h")], [Html.text("qa.question.unanswered_24h")]),
                                    ]),
                                    Html.input([Attr.id("envoy-sim-event-domain"), Attr.type_("text"), Attr.class("input mono"), Attr.value("ig"), Attr.style("height", "28px"), Attr.style("width", "76px"), Attr.style("font-size", "11.5px"), Attr.title("Domain code")], []),
                                    Html.input([Attr.id("envoy-sim-event-summary"), Attr.type_("text"), Attr.class("input"), Attr.value("P1 freshness SLA breach detected on ig.positions"), Attr.style("height", "28px"), Attr.style("flex", "1"), Attr.style("min-width", "200px"), Attr.style("font-size", "11.5px")], []),
                                    Html.button([Attr.type_("button"), Attr.id("btn-envoy-dispatch-event"), Attr.class("btn btn-sm btn-primary")], [Html.text("Dispatch Event")]),
                                ],
                            ),
                            Html.div([Attr.id("envoy-mandates-list"), Attr.class("w-stack"), Attr.style("gap", "8px")], [
                                Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Loading standing 24×7 mandates…")]),
                            ]),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-card w-stack"), Attr.data("agents-panel", "traces"), Attr.style("padding", "14px"), Attr.style("gap", "12px")],
                        [
                            Html.div(
                                [Attr.class("w-row")],
                                [
                                    Html.div(
                                        [],
                                        [
                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Envoy Runs & W3C Trace Explorer")]),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Every interactive turn and 24×7 autonomous run is persisted with W3C trace IDs, Anthropic token/cache accounting, Cedar tool decisions, Audit Ledger sequences, and inline HITL resume controls.")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                        [
                                            Html.select([Attr.id("envoy-runs-status-filter"), Attr.class("input"), Attr.style("height", "28px"), Attr.style("font-size", "11.5px")], [
                                                Html.option([Attr.value("all")], [Html.text("All Statuses")]),
                                                Html.option([Attr.value("awaiting_hitl")], [Html.text("Awaiting HITL")]),
                                                Html.option([Attr.value("completed")], [Html.text("Completed")]),
                                                Html.option([Attr.value("denied")], [Html.text("Denied")]),
                                                Html.option([Attr.value("revoked")], [Html.text("Revoked")]),
                                            ]),
                                            Html.select([Attr.id("envoy-runs-mode-filter"), Attr.class("input"), Attr.style("height", "28px"), Attr.style("font-size", "11.5px")], [
                                                Html.option([Attr.value("all")], [Html.text("All Modes")]),
                                                Html.option([Attr.value("interactive_chat")], [Html.text("Interactive Chat")]),
                                                Html.option([Attr.value("event_triggered")], [Html.text("24×7 Event")]),
                                                Html.option([Attr.value("scheduled_autonomous")], [Html.text("24×7 Scheduled")]),
                                                Html.option([Attr.value("inline_assist")], [Html.text("Inline Assist")]),
                                            ]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-envoy-refresh-runs"), Attr.class("btn btn-sm")], [Html.text("Refresh")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.style("display", "grid"), Attr.style("grid-template-columns", "minmax(320px, 1fr) minmax(360px, 1.15fr)"), Attr.style("gap", "12px"), Attr.style("align-items", "start")],
                                [
                                    Html.div([Attr.id("envoy-runs-list"), Attr.class("w-stack"), Attr.style("gap", "6px")], [
                                        Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Loading Envoy run history…")]),
                                    ]),
                                    Html.div([Attr.id("envoy-trace-inspector"), Attr.class("w-card w-stack"), Attr.style("padding", "12px"), Attr.style("gap", "8px"), Attr.style("background", "var(--surface-subtle,#f8fafc)")], [
                                        Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Select any run on the left — or trigger a 24×7 mandate — to inspect its full waterfall trace, Anthropic token metrics, and linked Audit Ledger entries.")]),
                                    ]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-card w-stack"), Attr.data("agents-panel", "obo"), Attr.style("padding", "14px")],
                        [
                            Html.div(
                                [Attr.class("w-row")],
                                [
                                    Html.div(
                                        [],
                                        [
                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Active OBO Delegation Registry")]),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Instant revocation terminates active agent streams immediately"), Html.span([Attr.class("portico-ui-debug")], [Html.text(" (propagates over Valkey and signed BFF hooks)")]), Html.text(".")]),
                                        ],
                                    ),
                                    Html.button(
                                        [
                                            Attr.type_("button"),
                                            Attr.class("btn btn-sm btn-primary"),
                                            Attr.data("start-workflow", "obo_agent_attestation"),
                                            Attr.data("agents-review-delegation-btn", "true"),
                                        ],
                                        [Html.text("Review / Amend Delegation"), Html.span([Attr.class("portico-ui-debug")], [Html.text(" (Typed ADT)")])],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-table-wrap")],
                                [
                                    Html.table(
                                        [Attr.class("portico-table portico-table-compact")],
                                        [
                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Delegation ID")]), Html.th([], [Html.text("Acting Agent")]), Html.th([], [Html.text("Human Subject")]), Html.th([], [Html.text("Effective Intersection")]), Html.th([], [Html.text("Status")]), Html.th([], [Html.text("Action")])])]),
                                            Html.tbody([], obo_delegations_rows_vnodes(m.obo_rows)),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-card w-stack"), Attr.data("agents-panel", "runner"), Attr.style("padding", "14px"), Attr.style("background", "var(--surface-subtle,#f8fafc)")],
                        [
                            Html.div(
                                [Attr.class("w-row")],
                                [
                                    Html.div(
                                        [],
                                        [
                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Interactive MCP Tool Runner"), Html.span([Attr.class("portico-ui-debug")], [Html.text(" (JSON-RPC 2.0 · "), Html.code([], [Html.text("POST /api/mcp")]), Html.text(")")])]),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Execute any manifest-derived MCP tool and observe HITL approval gates, column masking, OBO revocation, and W3C trace audit correlation.")]),
                                        ],
                                    ),
                                    Html.div([Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")], preset_btns),
                                ],
                            ),
                            Html.form(
                                [Attr.id("portico-mcp-runner-form"), Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "10px"), Attr.style("align-items", "flex-end")],
                                [
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("Caller Principal")]),
                                            Html.select([Attr.id("mcp-principal"), Attr.class("input"), Attr.style("height", "30px"), Attr.style("font-size", "12px")], principal_opts),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("MCP Tool")]),
                                            Html.select([Attr.id("mcp-tool-select"), Attr.class("input mono"), Attr.style("height", "30px"), Attr.style("min-width", "220px"), Attr.style("font-size", "12px")], tool_opts),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "flex"), Attr.style("flex-direction", "column"), Attr.style("gap", "4px"), Attr.style("font-size", "12px")],
                                        [
                                            Html.span([Attr.class("text-muted")], [Html.text("Arguments JSON")]),
                                            Html.input([Attr.id("mcp-args-input"), Attr.type_("text"), Attr.value(m.default_mcp_args), Attr.class("input mono"), Attr.style("height", "30px"), Attr.style("width", "230px"), Attr.style("font-size", "12px")], []),
                                        ],
                                    ),
                                    Html.label(
                                        [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("font-size", "12px"), Attr.style("height", "30px")],
                                        [
                                            Html.input([Attr.id("mcp-hitl-checkbox"), Attr.type_("checkbox")], []),
                                            Html.span([], [Html.text("Human Approval (HITL)")]),
                                        ],
                                    ),
                                    Html.button([Attr.type_("submit"), Attr.id("btn-mcp-run"), Attr.class("btn btn-sm btn-primary"), Attr.style("height", "30px")], [Html.span([Attr.class("portico-ui-clean-only")], [Html.text("Invoke Tool")]), Html.span([Attr.class("portico-ui-debug")], [Html.text("Invoke JSON-RPC 2.0")])]),
                                ],
                            ),
                            Html.div(
                                [Attr.id("mcp-runner-result"), Attr.class("w-card w-stack"), Attr.style("padding", "12px"), Attr.style("background", "#fff")],
                                [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Choose a preset or invoke any MCP tool to inspect policy HITL + OBO enforcement live.")])],
                            ),
                        ],
                    ),
                    mcp_catalog_region_vnode(m.mcp_tools, m.mcp_catalog_state),
                ],
            )
        )
    }
}

expect {
    empty_draft = {
        slice_id: "",
        contract_id: "",
        contract_label: "",
        ver_suffix: "",
        dataset_id: "",
        findings_pill_class: "",
        findings_label: "",
        summary: "",
        contract_href: "",
        other_drafts: [],
    }
    pol_h = GovernanceViews.render_policies_console_html({
        principal_slug: "carol",
        total_policies: 12,
        slice_count: 2,
        has_staged_draft: False,
        staged_draft: empty_draft,
        sim_presets: [{ id: "p1", label: "Preset One" }],
        sim_principal_options: [{ value: "carol", label: "Carol", selected: True }],
        default_action: "Action::QueryPaged",
        default_resource: "core.default",
        default_columns: "id,name",
        draft_slice_options: [{ value: "core", label: "core (12 rules)", selected: True }],
        default_draft_cedar: "permit (principal, action, resource);",
        slices: [],
    })
    p1 = {
        id: "prop-1",
        slice_id: "core",
        policy_count: 3,
        proposer: "alice",
        second_governor: "carol",
        status: "pending",
        applied_generation: 0,
        approved_by: "",
        rejected_by: "",
        rolled_back_by: "",
    }
    props_h = GovernanceViews.render_policy_proposals_tbody_html([p1])
    tools = [
        {
            name: "core.query",
            slice_id: "core",
            action: "Action::QueryPaged",
            require_human_approval: False,
            allow_autonomous: True,
            search_hay: "core.query core action::querypaged",
        },
        {
            name: "core.approve",
            slice_id: "core",
            action: "Action::Approve",
            require_human_approval: True,
            allow_autonomous: False,
            search_hay: "core.approve core action::approve hitl",
        },
    ]
    st = {
        mode: "all",
        query: "",
        query_lower: "",
        fragment_base: "/api/agents/fragments/catalog?principal=alice",
    }
    mcp_all = GovernanceViews.render_mcp_catalog_region_html(tools, st)
    mcp_hitl = GovernanceViews.render_mcp_catalog_region_html(tools, { ..st, mode: "hitl" })
    mcp_empty = GovernanceViews.render_mcp_catalog_region_html(tools, { ..st, query: "zzz", query_lower: "zzz" })
    agents_h = GovernanceViews.render_agents_console_html({
        principal_slug: "carol",
        primary_delegation: "del-1",
        obo_revoked: False,
        obo_rows: [],
        total_mcp_tools: 2,
        mcp_presets: [{ id: "m1", label: "List Tools" }],
        mcp_principal_options: [{ value: "carol", label: "Carol", selected: True }],
        mcp_tool_options: [{ value: "core.query", label: "core.query", selected: False }],
        default_mcp_args: "{}",
        mcp_tools: tools,
        mcp_catalog_state: st,
    })

    detail_h = GovernanceViews.render_policy_detail_html({
        slice_id: "access_requests",
        policy_id: "access-agent-forbid-approve",
        effect_label: "Forbid",
        effect_tone: "pill-danger",
        principal_scope: "Agent",
        action_scope: "Action::ApproveAccess",
        resource_scope: "Dataset::\"access_requests.requests\"",
        conditions_summary: "AI agents are forbidden from approving access requests",
        is_obo_guardrail: True,
        policy_source: "@id(\"access-agent-forbid-approve\")\nforbid (principal is Agent, action == Action::\"ApproveAccess\", resource);",
        slice_policy_count: 4,
        playground_href: "/policies?draft_slice=access_requests",
        all_policies_href: "/policies",
        search_href: "/search?type=cedar_policy",
        can_open_playground: True,
        siblings: [{ policy_id: "access-agent-forbid-approve", href: "/policies/access_requests/access-agent-forbid-approve", is_current: True }],
    })

    pol_h.contains("data-policies-console-roc-ssr=\"true\"")
        and detail_h.contains("data-policy-detail-roc-ssr=\"true\"")
        and detail_h.contains("access-agent-forbid-approve")
        and pol_h.contains("Cedar Policy Playground &amp; SoD Promotion")
        and agents_h.contains("data-agents-console-roc-ssr=\"true\"")
        and agents_h.contains("Envoy AI Agents, 24×7 Mandates &amp; Trace Explorer")
        and props_h.contains("data-policy-proposals-roc-ssr=\"true\"")
        and props_h.contains("Approve &amp; Hot-Reload (carol)")
        and mcp_all.contains("2 tools")
        and mcp_all.contains("data-mcp-catalog-roc-ssr=\"true\"")
        and mcp_hitl.contains("1 tool")
        and mcp_hitl.contains("data-mcp-tool-row=\"core.approve\"")
        and !mcp_hitl.contains("data-mcp-tool-row=\"core.query\"")
        and mcp_empty.contains("0 tools")
        and mcp_empty.contains("data-mcp-catalog-reset=\"true\"")
}
