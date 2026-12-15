# Pure Roc 0.1.0 SSR + Hypermedia Fragment Views: `WorkflowViews` (Core `portico-web`)
# Single source of truth for BOTH initial Axum SSR (`GET /workflows`) and live Datastar/HTMX-style
# morphing fragments (`GET /api/workflows/fragments/instances`):
# - Pure Roc multi-word search + status / ownership / escalation / expiration filtering
# - Typed `web.Html` + `web.Attr` DSL with `Attr.hm_get` / `Attr.hm_target` / `Attr.hm_swap("morph")`
# - Transpiled directly to zero-dependency Rust via `roc-forge build --emit=rs`
# - Verified identically under native `roc check` / `roc test` AND `cargo test`

import web.Html
import web.Attr

WorkflowViews :: {}.{
    WorkflowInstanceRow : {
        instance_id : Str,
        inspect_href : Str,
        def_id : Str,
        def_title : Str,
        status : Str,
        status_lower : Str,
        status_pill : Str,
        version : U64,
        initiator_id : Str,
        scope_label : Str,
        open_task_count : U64,
        active_assignees : Str,
        review_task_id : Str,
        is_active : Bool,
        is_mine : Bool,
        has_escalated : Bool,
        is_expired : Bool,
        is_bundle : Bool,
        bundle_badge_text : Str,
        parent_instance_id : Str,
        parent_href : Str,
        parent_progress_text : Str,
        context_summary : Str,
        search_hay : Str,
    }

    WorkflowInstancesState : {
        tenant_id : Str,
        active_filter : Str,
        query : Str,
        query_lower : Str,
        caller_open_count : U64,
        active_count : U64,
        escalated_count : U64,
        completed_count : U64,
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

    matches_instance_filter : WorkflowInstanceRow, Str -> Bool
    matches_instance_filter = |row, filt|
        if filt == "all" or filt == "" {
            True
        } else if filt == "mine" {
            row.is_mine
        } else if filt == "active" {
            row.is_active
        } else if filt == "escalated" {
            row.has_escalated
        } else if filt == "completed" {
            row.status_lower == "completed"
        } else if filt == "expired" {
            row.is_expired or row.status_lower == "expired"
        } else {
            row.status_lower == filt
        }

    filter_instances : List(WorkflowInstanceRow), WorkflowInstancesState -> List(WorkflowInstanceRow)
    filter_instances = |rows, st|
        rows
        |> List.keep_if(|row|
            matches_instance_filter(row, st.active_filter)
                and matches_query_terms(row.search_hay, st.query_lower)
        )

    instances_fragment_url : WorkflowInstancesState, Str, Str -> Str
    instances_fragment_url = |st, filter_key, query| {
        with_f =
            if filter_key == "all" or filter_key == "" {
                st.fragment_base
            } else {
                "${st.fragment_base}&filter=${filter_key}"
            }
        if query == "" {
            with_f
        } else {
            "${with_f}&q=${query}"
        }
    }

    render_filter_btn : WorkflowInstancesState, Str, Str -> Html.VNode({})
    render_filter_btn = |st, key, label| {
        is_active =
            if key == "all" {
                st.active_filter == "all" or st.active_filter == ""
            } else {
                st.active_filter == key
            }
        Html.button(
            [
                Attr.type_("button"),
                Attr.class(if is_active { "portico-wf-filter-btn is-active" } else { "portico-wf-filter-btn" }),
                Attr.data("wf-instance-filter", key),
                Attr.aria_pressed(is_active),
                Attr.hm_get(instances_fragment_url(st, key, st.query)),
                Attr.hm_target("#portico-wf-instances-region"),
                Attr.hm_swap("morph"),
            ],
            [Html.text(label)],
        )
    }

    render_instance_row : WorkflowInstanceRow -> Html.VNode({})
    render_instance_row = |row| {
        bundle_badge =
            if row.bundle_badge_text == "" {
                Html.none({})
            } else {
                Html.fragment([
                    Html.text(" "),
                    Html.span([Attr.class("pill pill-accent mono")], [Html.text(row.bundle_badge_text)]),
                ])
            }
        parent_banner =
            if row.parent_instance_id == "" {
                Html.none({})
            } else {
                Html.div(
                    [
                        Attr.class("portico-wf-inline-parent-banner"),
                        Attr.data("wf-parent-banner", "true"),
                        Attr.data("parent-instance-id", row.parent_instance_id),
                    ],
                    [
                        Html.text("Part of Change Bundle "),
                        Html.a([Attr.class("portico-kpi-link mono"), Attr.href(row.parent_href)], [Html.text(row.parent_instance_id)]),
                        Html.text(" (${row.parent_progress_text}) · "),
                        Html.a([Attr.class("portico-kpi-link"), Attr.href(row.parent_href)], [Html.text("↑ View Parent Bundle")]),
                    ],
                )
            }
        context_node =
            if row.context_summary == "" {
                Html.none({})
            } else {
                Html.div(
                    [Attr.class("text-muted"), Attr.style("font-size", "11.5px"), Attr.style("margin-top", "2px")],
                    [Html.text(row.context_summary)],
                )
            }
        esc_badge =
            if row.has_escalated {
                Html.fragment([
                    Html.text(" "),
                    Html.span([Attr.class("pill pill-danger")], [Html.text("Escalated")]),
                ])
            } else {
                Html.none({})
            }
        assignees_node =
            if row.active_assignees == "" {
                Html.none({})
            } else {
                Html.div(
                    [Attr.class("text-muted mono"), Attr.style("font-size", "11px")],
                    [Html.text(row.active_assignees)],
                )
            }
        review_btn =
            if row.review_task_id == "" {
                Html.none({})
            } else {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("btn btn-sm btn-primary"),
                        Attr.data("open-workflow-task", row.review_task_id),
                    ],
                    [Html.text("Review / Act")],
                )
            }

        Html.keyed(
            "tr",
            "wf-${row.instance_id}",
            [
                Attr.class("portico-wf-instance-row"),
                Attr.data("instance-id", row.instance_id),
                Attr.data("instance-status", row.status),
                Attr.data("instance-active", if row.is_active { "true" } else { "false" }),
                Attr.data("instance-mine", if row.is_mine { "true" } else { "false" }),
                Attr.data("instance-escalated", if row.has_escalated { "true" } else { "false" }),
                Attr.data("instance-expired", if row.is_expired { "true" } else { "false" }),
                Attr.data("instance-bundle", if row.is_bundle { "true" } else { "false" }),
            ],
            [
                Html.td(
                    [Attr.class("mono")],
                    [Html.a([Attr.class("portico-kpi-link"), Attr.href(row.inspect_href)], [Html.text(row.instance_id)])],
                ),
                Html.td(
                    [],
                    [
                        Html.strong([], [Html.text(row.def_title)]),
                        bundle_badge,
                        parent_banner,
                        context_node,
                        Html.div([Attr.class("text-muted mono"), Attr.style("font-size", "11px")], [Html.text(row.def_id)]),
                    ],
                ),
                Html.td(
                    [],
                    [
                        Html.span([Attr.class("pill ${row.status_pill}")], [Html.text(row.status)]),
                        esc_badge,
                    ],
                ),
                Html.td([Attr.class("mono")], [Html.text("v${row.version.to_str()}")]),
                Html.td([Attr.class("mono")], [Html.text(row.initiator_id)]),
                Html.td([], [Html.span([Attr.class("pill")], [Html.text(row.scope_label)])]),
                Html.td(
                    [],
                    [
                        Html.span([Attr.class("mono")], [Html.text(row.open_task_count.to_str())]),
                        assignees_node,
                    ],
                ),
                Html.td(
                    [],
                    [
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                            [
                                Html.a([Attr.class("btn btn-sm"), Attr.href(row.inspect_href)], [Html.text("Inspect")]),
                                review_btn,
                            ],
                        ),
                    ],
                ),
            ],
        )
    }

    render_instances_region : List(WorkflowInstanceRow), WorkflowInstancesState -> Html.VNode({})
    render_instances_region = |rows, st| {
        filtered = filter_instances(rows, st)
        total_cnt = rows.len()
        vis_cnt = filtered.len()
        row_nodes = filtered |> List.map(render_instance_row)

        empty_node =
            if vis_cnt == 0 {
                Html.div(
                    [
                        Attr.class("w-row"),
                        Attr.style("gap", "10px"),
                        Attr.style("align-items", "center"),
                        Attr.style("padding", "10px 4px"),
                        Attr.data("wf-instance-empty", "true"),
                    ],
                    [
                        Html.span(
                            [Attr.class("text-muted"), Attr.style("font-size", "13px")],
                            [Html.text("No workflow instances match the active filter.")],
                        ),
                        if total_cnt > 0 {
                            Html.button(
                                [
                                    Attr.type_("button"),
                                    Attr.class("btn btn-sm"),
                                    Attr.data("wf-instance-reset", "true"),
                                    Attr.hm_get(instances_fragment_url(st, "all", "")),
                                    Attr.hm_target("#portico-wf-instances-region"),
                                    Attr.hm_swap("morph"),
                                ],
                                [Html.text("Clear Workflow Filters")],
                            )
                        } else {
                            Html.none({})
                        },
                    ],
                )
            } else {
                Html.none({})
            }

        Html.keyed(
            "div",
            "portico-wf-instances-region",
            [
                Attr.id("portico-wf-instances-region"),
                Attr.class("w-stack"),
                Attr.style("gap", "12px"),
                Attr.data("wf-instances-roc-ssr", "true"),
            ],
            [
                Html.div(
                    [Attr.class("portico-wf-inbox-header")],
                    [
                        Html.div(
                            [],
                            [
                                Html.h2([Attr.id("portico-wf-instances-heading"), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("Workflow Instances")]),
                                Html.p(
                                    [Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")],
                                    [
                                        Html.text("Live durable instances scoped to tenant "),
                                        Html.code([], [Html.text(st.tenant_id)]),
                                        Html.text("."),
                                    ],
                                ),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-wf-filter-bar"), Attr.role("group"), Attr.aria_label("Filter workflow instances")],
                            [
                                Html.input(
                                    [
                                        Attr.id("portico-wf-instance-search"),
                                        Attr.type_("search"),
                                        Attr.name("q"),
                                        Attr.class("portico-wf-control"),
                                        Attr.style("max-width", "230px"),
                                        Attr.style("padding", "5px 10px"),
                                        Attr.style("font-size", "12.5px"),
                                        Attr.data("wf-instance-search", "true"),
                                        Attr.placeholder("Search ID, subject, persona…"),
                                        Attr.aria_label("Search workflow instances"),
                                        Attr.value(st.query),
                                        Attr.hm_get(instances_fragment_url(st, st.active_filter, "")),
                                        Attr.hm_target("#portico-wf-instances-region"),
                                        Attr.hm_swap("morph"),
                                        Attr.hm_trigger("input delay:120ms, search"),
                                    ],
                                    [],
                                ),
                                render_filter_btn(st, "all", "All (${total_cnt.to_str()})"),
                                render_filter_btn(st, "mine", "Assigned to Me (${st.caller_open_count.to_str()})"),
                                render_filter_btn(st, "active", "Active (${st.active_count.to_str()})"),
                                render_filter_btn(st, "escalated", "Escalated (${st.escalated_count.to_str()})"),
                                render_filter_btn(st, "completed", "Completed (${st.completed_count.to_str()})"),
                                render_filter_btn(st, "expired", "Expired"),
                                Html.span([Attr.class("pill mono"), Attr.data("wf-instance-live-count", "true")], [Html.text("${vis_cnt.to_str()} shown")]),
                            ],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.class("portico-health-matrix")],
                    [
                        Html.table(
                            [Attr.aria_label("Workflow Instances")],
                            [
                                Html.thead(
                                    [],
                                    [
                                        Html.tr(
                                            [],
                                            [
                                                Html.th([], [Html.text("Instance ID")]),
                                                Html.th([], [Html.text("Definition")]),
                                                Html.th([], [Html.text("Status")]),
                                                Html.th([], [Html.text("Version")]),
                                                Html.th([], [Html.text("Initiator")]),
                                                Html.th([], [Html.text("Scope")]),
                                                Html.th([], [Html.text("Open Tasks / Assignees")]),
                                                Html.th([], [Html.text("Actions")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.tbody([], row_nodes),
                            ],
                        ),
                    ],
                ),
                empty_node,
            ],
        )
    }

    render_instances_region_html : List(WorkflowInstanceRow), WorkflowInstancesState -> Str
    render_instances_region_html = |rows, st|
        Html.to_html(render_instances_region(rows, st))

    # -------------------------------------------------------------------------
    # Persona Home Workflow Inbox + Shared Workflow Task Row
    # -------------------------------------------------------------------------

    InboxTaskRow : {
        task_id : Str,
        instance_id : Str,
        step_id : Str,
        def_title : Str,
        title : Str,
        kind : Str,
        kind_label : Str,
        status : Str,
        status_lower : Str,
        status_pill : Str,
        is_escalated : Bool,
        escalation_tier : U64,
        escalation_label : Str,
        due_at_unix : U64,
        sla_urgency_class : Str,
        sla_label : Str,
        assignee_label : Str,
        scope_label : Str,
        instance_href : Str,
        instance_version : U64,
        primary_cta_label : Str,
        can_claim : Bool,
        can_reassign : Bool,
        read_only : Bool,
        search_hay : Str,
    }

    InboxSectionState : {
        section_id : Str,
        heading_id : Str,
        title : Str,
        subtitle : Str,
        empty_message : Str,
        active_filter : Str,
        query : Str,
        query_lower : Str,
        show_timer_tick : Bool,
        read_only : Bool,
        fragment_base : Str,
    }

    inbox_fragment_url : InboxSectionState, Str, Str -> Str
    inbox_fragment_url = |st, filter_key, query| {
        with_f =
            if filter_key == "all" or filter_key == "" {
                st.fragment_base
            } else {
                "${st.fragment_base}&filter=${filter_key}"
            }
        if query == "" {
            with_f
        } else {
            "${with_f}&q=${query}"
        }
    }

    matches_inbox_filter : InboxTaskRow, Str -> Bool
    matches_inbox_filter = |row, filt|
        if filt == "all" or filt == "" {
            True
        } else if filt == "escalated" {
            row.is_escalated or row.status_lower == "escalated" or row.escalation_tier > 0
        } else if filt == "open" {
            row.status_lower == ""
                or row.status_lower == "open"
                or row.status_lower == "claimed"
                or row.status_lower == "escalated"
        } else if filt == "approval" or filt == "acknowledgement" or filt == "human_task" {
            row.kind == filt
        } else {
            row.status_lower == filt or row.kind == filt
        }

    filter_inbox_tasks : List(InboxTaskRow), InboxSectionState -> List(InboxTaskRow)
    filter_inbox_tasks = |tasks, st|
        tasks
        |> List.keep_if(|t|
            matches_inbox_filter(t, st.active_filter)
                and matches_query_terms(t.search_hay, st.query_lower)
        )

    render_inbox_task_row : InboxTaskRow -> Html.VNode({})
    render_inbox_task_row = |t| {
        esc_pill =
            if t.is_escalated {
                Html.span([Attr.class("pill pill-danger")], [Html.text(t.escalation_label)])
            } else {
                Html.none({})
            }
        sla_node =
            if t.sla_label == "" {
                Html.none({})
            } else {
                Html.span(
                    [Attr.class("portico-sla-badge${t.sla_urgency_class}"), Attr.data("due-unix", t.due_at_unix.to_str())],
                    [Html.text(t.sla_label)],
                )
            }
        claim_btn =
            if t.can_claim {
                Html.button(
                    [Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("claim-workflow-task", t.task_id)],
                    [Html.text("Claim")],
                )
            } else {
                Html.none({})
            }
        reassign_btn =
            if t.can_reassign {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("btn btn-sm"),
                        Attr.data("reassign-workflow-task", t.task_id),
                        Attr.data("task-title", t.title),
                        Attr.data("instance-version", t.instance_version.to_str()),
                        Attr.disabled(t.read_only),
                    ],
                    [Html.text("Reassign")],
                )
            } else {
                Html.none({})
            }
        row_cls =
            if t.is_escalated {
                "portico-wf-task-row is-escalated"
            } else {
                "portico-wf-task-row"
            }

        Html.keyed(
            "article",
            "task-${t.task_id}",
            [
                Attr.class(row_cls),
                Attr.data("task-id", t.task_id),
                Attr.data("step-id", t.step_id),
                Attr.data("status", t.status),
                Attr.data("kind", t.kind),
                Attr.data("escalated", if t.is_escalated { "true" } else { "false" }),
                Attr.data("escalation-tier", t.escalation_tier.to_str()),
            ],
            [
                Html.div(
                    [Attr.class("portico-wf-task-main")],
                    [
                        Html.div(
                            [Attr.class("portico-wf-task-title-row")],
                            [
                                Html.span([Attr.class("pill pill-primary")], [Html.text(t.def_title)]),
                                Html.span([Attr.class("pill pill-accent")], [Html.text(t.kind_label)]),
                                Html.span([Attr.class("pill ${t.status_pill}")], [Html.text(t.status)]),
                                esc_pill,
                                sla_node,
                            ],
                        ),
                        Html.h3([Attr.class("portico-wf-task-title")], [Html.text(t.title)]),
                        Html.div(
                            [Attr.class("portico-wf-task-meta")],
                            [
                                Html.span([Attr.class("mono")], [Html.text("task: ${t.task_id}")]),
                                Html.span([Attr.class("mono")], [Html.text("instance: ${t.instance_id}")]),
                                Html.span([], [Html.text("step: "), Html.code([], [Html.text(t.step_id)])]),
                                Html.span([], [Html.text(t.assignee_label)]),
                                Html.span([], [Html.text("scope: "), Html.strong([], [Html.text(t.scope_label)])]),
                            ],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.class("portico-wf-task-actions")],
                    [
                        Html.button(
                            [Attr.type_("button"), Attr.class("btn btn-sm btn-primary"), Attr.data("open-workflow-task", t.task_id)],
                            [Html.text(t.primary_cta_label)],
                        ),
                        claim_btn,
                        reassign_btn,
                        Html.a([Attr.class("btn btn-sm"), Attr.href(t.instance_href)], [Html.text("Instance")]),
                    ],
                ),
            ],
        )
    }

    render_inbox_task_row_html : InboxTaskRow -> Str
    render_inbox_task_row_html = |t|
        Html.to_html(render_inbox_task_row(t))

    render_inbox_filter_btn : InboxSectionState, Str, Str -> Html.VNode({})
    render_inbox_filter_btn = |st, key, label| {
        is_act =
            if key == "all" {
                st.active_filter == "all" or st.active_filter == ""
            } else {
                st.active_filter == key
            }
        Html.button(
            [
                Attr.type_("button"),
                Attr.class(if is_act { "portico-wf-filter-btn is-active" } else { "portico-wf-filter-btn" }),
                Attr.data("inbox-filter", key),
                Attr.aria_pressed(is_act),
                Attr.hm_get(inbox_fragment_url(st, key, st.query)),
                Attr.hm_target("#${st.section_id}"),
                Attr.hm_swap("morph"),
            ],
            [Html.text(label)],
        )
    }

    render_inbox_section : List(InboxTaskRow), InboxSectionState -> Html.VNode({})
    render_inbox_section = |tasks, st| {
        filtered = filter_inbox_tasks(tasks, st)
        total_cnt = tasks.len()
        vis_cnt = filtered.len()
        count_noun = if vis_cnt == 1 { "task" } else { "tasks" }
        task_nodes = filtered |> List.map(render_inbox_task_row)

        tick_controls =
            if st.show_timer_tick {
                Html.div(
                    [Attr.class("w-inline")],
                    [
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class("btn btn-sm"),
                                Attr.data("workflow-timer-tick", "true"),
                                Attr.data("advance-secs", "3600"),
                                Attr.disabled(st.read_only),
                            ],
                            [Html.text("Simulate SLA +1h")],
                        ),
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class("btn btn-sm"),
                                Attr.data("workflow-timer-tick", "true"),
                                Attr.data("advance-secs", "86400"),
                                Attr.disabled(st.read_only),
                            ],
                            [Html.text("Simulate SLA +24h")],
                        ),
                    ],
                )
            } else {
                Html.none({})
            }

        empty_node =
            if vis_cnt == 0 {
                Html.div(
                    [
                        Attr.class("w-row"),
                        Attr.style("gap", "10px"),
                        Attr.style("align-items", "center"),
                        Attr.style("padding", "12px 4px"),
                        Attr.data("inbox-empty", "true"),
                    ],
                    [
                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "13px")], [Html.text(st.empty_message)]),
                        if total_cnt > 0 {
                            Html.button(
                                [
                                    Attr.type_("button"),
                                    Attr.class("btn btn-sm"),
                                    Attr.data("inbox-reset", "true"),
                                    Attr.hm_get(inbox_fragment_url(st, "all", "")),
                                    Attr.hm_target("#${st.section_id}"),
                                    Attr.hm_swap("morph"),
                                ],
                                [Html.text("Clear Task Filters")],
                            )
                        } else {
                            Html.none({})
                        },
                    ],
                )
            } else {
                Html.none({})
            }

        Html.keyed(
            "section",
            st.section_id,
            [
                Attr.id(st.section_id),
                Attr.class("portico-wf-inbox"),
                Attr.attr("aria-labelledby", st.heading_id),
                Attr.data("persona-section", "workflow_inbox"),
                Attr.data("wf-inbox-roc-ssr", "true"),
            ],
            [
                Html.div(
                    [Attr.class("portico-wf-inbox-header")],
                    [
                        Html.div(
                            [],
                            [
                                Html.h2([Attr.id(st.heading_id), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text(st.title)]),
                                Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")], [Html.text(st.subtitle)]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                            [
                                Html.span([Attr.class("text-muted mono"), Attr.data("inbox-live-count", "true")], [Html.text("${vis_cnt.to_str()} ${count_noun} shown")]),
                                tick_controls,
                            ],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.class("portico-wf-filter-bar"), Attr.role("toolbar"), Attr.aria_label("Filter workflow tasks")],
                    [
                        Html.input(
                            [
                                Attr.id("${st.section_id}-search"),
                                Attr.type_("search"),
                                Attr.name("q"),
                                Attr.class("portico-wf-control"),
                                Attr.style("max-width", "210px"),
                                Attr.style("padding", "4px 10px"),
                                Attr.style("font-size", "12.5px"),
                                Attr.placeholder("Search tasks…"),
                                Attr.aria_label("Search workflow tasks"),
                                Attr.value(st.query),
                                Attr.data("inbox-search", "true"),
                                Attr.hm_get(inbox_fragment_url(st, st.active_filter, "")),
                                Attr.hm_target("#${st.section_id}"),
                                Attr.hm_swap("morph"),
                                Attr.hm_trigger("input delay:120ms, search"),
                            ],
                            [],
                        ),
                        render_inbox_filter_btn(st, "all", "All"),
                        render_inbox_filter_btn(st, "open", "Open"),
                        render_inbox_filter_btn(st, "escalated", "Escalated"),
                        render_inbox_filter_btn(st, "approval", "Approvals"),
                        render_inbox_filter_btn(st, "acknowledgement", "Acknowledgements"),
                        render_inbox_filter_btn(st, "human_task", "Tasks"),
                    ],
                ),
                Html.div([Attr.class("portico-wf-task-list")], task_nodes |> List.concat([empty_node])),
            ],
        )
    }

    render_inbox_section_html : List(InboxTaskRow), InboxSectionState -> Str
    render_inbox_section_html = |tasks, st|
        Html.to_html(render_inbox_section(tasks, st))

    # -------------------------------------------------------------------------
    # Workflow Detail — Timers & Event Timeline Rows
    # -------------------------------------------------------------------------

    WorkflowTimerRow : {
        timer_id : Str,
        kind : Str,
        tier : U64,
        state_label : Str,
        state_pill : Str,
        is_pending : Bool,
        fire_at_unix : U64,
        sla_urgency_class : Str,
        sla_label : Str,
    }

    WorkflowEventRow : {
        seq : U64,
        event_kind : Str,
        actor_id : Str,
        step_id : Str,
        recorded_at_unix : U64,
        payload_json : Str,
        tone_class : Str,
    }

    detail_timers_vnodes : List(WorkflowTimerRow) -> List(Html.VNode({}))
    detail_timers_vnodes = |timers| {
        if timers.len() == 0 {
            [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("No SLA or delay timers scheduled for this instance.")])])]
        } else {
            timers
            |> List.map(|tm| {
                sched_cell =
                    if tm.is_pending {
                        Html.span(
                            [Attr.class("portico-sla-badge${tm.sla_urgency_class}"), Attr.data("due-unix", tm.fire_at_unix.to_str())],
                            [Html.text(tm.sla_label)],
                        )
                    } else {
                        Html.span([Attr.class("mono")], [Html.text(tm.fire_at_unix.to_str())])
                    }
                Html.keyed(
                    "tr",
                    "timer-${tm.timer_id}",
                    [],
                    [
                        Html.td([Attr.class("mono")], [Html.text(tm.timer_id)]),
                        Html.td([], [Html.span([Attr.class("pill pill-accent")], [Html.text(tm.kind)])]),
                        Html.td([Attr.class("mono")], [Html.text("T${tm.tier.to_str()}")]),
                        Html.td([], [sched_cell]),
                        Html.td([], [Html.span([Attr.class("pill ${tm.state_pill}")], [Html.text(tm.state_label)])]),
                    ],
                )
            })
        }
    }

    render_detail_timers_html : List(WorkflowTimerRow) -> Str
    render_detail_timers_html = |timers|
        Html.to_html(Html.fragment(detail_timers_vnodes(timers)))

    detail_events_vnodes : List(WorkflowEventRow) -> List(Html.VNode({}))
    detail_events_vnodes = |events| {
        if events.len() == 0 {
            [Html.li([Attr.class("portico-wf-timeline-item")], [Html.span([Attr.class("text-muted")], [Html.text("No workflow events recorded yet.")])])]
        } else {
            events
            |> List.map(|ev|
                Html.keyed(
                    "li",
                    "wfev-${ev.seq.to_str()}",
                    [Attr.class("portico-wf-timeline-item${ev.tone_class}"), Attr.data("event-seq", ev.seq.to_str())],
                    [
                        Html.div(
                            [Attr.class("portico-wf-timeline-head")],
                            [
                                Html.span([Attr.class("portico-wf-timeline-title")], [Html.text(ev.event_kind)]),
                                Html.span(
                                    [Attr.class("portico-wf-timeline-meta")],
                                    [Html.text("#${ev.seq.to_str()} · actor=${ev.actor_id} · step=${ev.step_id} · ts=${ev.recorded_at_unix.to_str()}")],
                                ),
                            ],
                        ),
                        Html.node(
                            "pre",
                            [
                                Attr.class("portico-wf-timeline-detail mono"),
                                Attr.data("code-lang", "json"),
                                Attr.style("white-space", "pre-wrap"),
                                Attr.style("overflow-x", "auto"),
                            ],
                            [Html.text(ev.payload_json)],
                        ),
                    ],
                )
            )
        }
    }

    render_detail_events_html : List(WorkflowEventRow) -> Str
    render_detail_events_html = |events|
        Html.to_html(Html.fragment(detail_events_vnodes(events)))

    # -------------------------------------------------------------------------
    # Macro Change Bundle Cards, Child-Parent Banners, Def Catalog & Console SLA Timers
    # -------------------------------------------------------------------------

    ChangeBundleChild : {
        child_instance_id : Str,
        branch_id : Str,
        child_def_id : Str,
        raw_status : Str,
        status_label : Str,
        status_pill : Str,
        tone_class : Str,
        child_href : Str,
    }

    ChangeBundleCard : {
        instance_id : Str,
        def_id : Str,
        def_title : Str,
        def_version : U64,
        initiator_id : Str,
        scope_label : Str,
        status : Str,
        status_pill : Str,
        is_active : Bool,
        done_count : U64,
        total_count : U64,
        focused : Bool,
        parent_href : Str,
        search_hay : Str,
        children : List(ChangeBundleChild),
    }

    SiblingBranchPill : {
        instance_id : Str,
        branch_id : Str,
        status_label : Str,
        tone_class : Str,
        href : Str,
        is_current : Bool,
    }

    ChildParentBanner : {
        parent_id : Str,
        parent_href : Str,
        done_count : U64,
        total_count : U64,
        branch_id : Str,
        siblings : List(SiblingBranchPill),
    }

    DagStepBadge : {
        css_class : Str,
        label : Str,
        title : Str,
    }

    DagStepPreview : {
        step_id : Str,
        kind_label : Str,
        kind_tone : Str,
        step_title : Str,
        badges : List(DagStepBadge),
        has_arrow : Bool,
    }

    FormFieldBadge : {
        key : Str,
        label : Str,
        adt_type : Str,
        is_typed_adt : Bool,
        is_conditional : Bool,
        branch_label : Str,
        required : Bool,
    }

    AdtLibraryEntry : {
        adt_name : Str,
        roc_signature : Str,
        option_api : Str,
        bound_field_count : U64,
        workflow_count : U64,
        description : Str,
    }

    WorkflowDefCard : {
        def_id : Str,
        title : Str,
        version : U64,
        owner_slice : Str,
        description : Str,
        start_disabled : Bool,
        steps : List(DagStepPreview),
        start_form_fields : List(FormFieldBadge),
        typed_adt_count : U64,
    }

    ConsoleTimerRow : {
        instance_id : Str,
        inspect_href : Str,
        def_title : Str,
        task_label : Str,
        kind : Str,
        tier : U64,
        fire_at_unix : U64,
        sla_urgency_class : Str,
        sla_label : Str,
    }

    change_bundle_card_vnode : ChangeBundleCard -> Html.VNode({})
    change_bundle_card_vnode = |b| {
        if b.children.len() == 0 {
            Html.none({})
        } else {
            segs =
                b.children
                |> List.map(|c|
                    Html.span(
                        [
                            Attr.class("portico-wf-bundle-seg ${c.tone_class}"),
                            Attr.data("branch-id", c.branch_id),
                            Attr.title("${c.branch_id}: ${c.status_label}"),
                        ],
                        [],
                    )
                )
            child_cards =
                b.children
                |> List.map(|c|
                    Html.keyed(
                        "div",
                        "bchild-${c.child_instance_id}",
                        [
                            Attr.class("portico-wf-child-card ${c.tone_class}"),
                            Attr.data("child-instance-id", c.child_instance_id),
                            Attr.data("branch-id", c.branch_id),
                            Attr.data("child-status", c.raw_status),
                        ],
                        [
                            Html.div(
                                [Attr.class("portico-wf-child-card-head")],
                                [
                                    Html.span([Attr.class("pill mono")], [Html.text(c.branch_id)]),
                                    Html.span([Attr.class("pill ${c.status_pill} mono")], [Html.text(c.status_label)]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-wf-child-card-meta")],
                                [
                                    Html.span([Attr.class("mono")], [Html.text(c.child_def_id)]),
                                    Html.span([Attr.class("text-muted mono")], [Html.text(c.child_instance_id)]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-wf-child-card-actions")],
                                [Html.a([Attr.class("btn btn-sm"), Attr.href(c.child_href)], [Html.text("Open Sub-Workflow →")])],
                            ),
                        ],
                    )
                )
            card_cls = if b.focused { "portico-wf-bundle-card is-focused" } else { "portico-wf-bundle-card" }
            Html.keyed(
                "article",
                "bundle-${b.instance_id}",
                    [
                        Attr.class(card_cls),
                        Attr.data("wf-bundle", "true"),
                        Attr.data("wf-bundle-roc-ssr", "true"),
                        Attr.data("instance-id", b.instance_id),
                        Attr.data("instance-status", b.status),
                        Attr.data("instance-active", if b.is_active { "true" } else { "false" }),
                        Attr.data("instance-search", b.search_hay),
                    ],
                    [
                        Html.div(
                            [Attr.class("portico-wf-bundle-head")],
                            [
                                Html.div(
                                    [Attr.class("w-stack"), Attr.style("gap", "4px"), Attr.style("min-width", "0")],
                                    [
                                        Html.div(
                                            [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                            [
                                                Html.span([Attr.class("pill pill-accent portico-wf-bundle-badge")], [Html.text("CHANGE BUNDLE · ${b.done_count.to_str()}/${b.total_count.to_str()} SUB-WORKFLOWS COMPLETE")]),
                                                Html.span([Attr.class("pill ${b.status_pill}")], [Html.text(b.status)]),
                                                Html.span([Attr.class("pill mono")], [Html.text(b.instance_id)]),
                                            ],
                                        ),
                                        Html.h3([Attr.class("portico-wf-bundle-title")], [Html.text(b.def_title)]),
                                        Html.p(
                                            [Attr.class("text-muted mono"), Attr.style("margin", "0"), Attr.style("font-size", "11.5px")],
                                            [Html.text("${b.def_id} v${b.def_version.to_str()} · initiator ${b.initiator_id} · scope ${b.scope_label}")],
                                        ),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                                    [Html.a([Attr.class("btn btn-sm btn-primary"), Attr.href(b.parent_href)], [Html.text("Inspect Macro DAG")])],
                                ),
                            ],
                        ),
                        Html.div(
                            [
                                Attr.class("portico-wf-bundle-progress"),
                                Attr.role("progressbar"),
                                Attr.attr("aria-valuemin", "0"),
                                Attr.attr("aria-valuemax", b.total_count.to_str()),
                                Attr.attr("aria-valuenow", b.done_count.to_str()),
                                Attr.aria_label("Change bundle progress: ${b.done_count.to_str()} of ${b.total_count.to_str()} sub-workflows complete"),
                            ],
                            segs,
                        ),
                        Html.div([Attr.class("portico-wf-child-grid"), Attr.aria_label("Nested sub-workflows for ${b.instance_id}")], child_cards),
                    ],
                )
        }
    }

    render_change_bundle_card_html : ChangeBundleCard -> Str
    render_change_bundle_card_html = |b|
        Html.to_html(change_bundle_card_vnode(b))

    child_parent_banner_vnode : ChildParentBanner -> Html.VNode({})
    child_parent_banner_vnode = |bn| {
        branch_chip =
            if bn.branch_id == "" {
                Html.none({})
            } else {
                Html.span([Attr.class("pill mono")], [Html.text("branch: ${bn.branch_id}")])
            }
        sib_row =
            if bn.siblings.len() == 0 {
                Html.none({})
            } else {
                sib_pills =
                    bn.siblings
                    |> List.map(|s| {
                        cls =
                            if s.is_current {
                                "portico-wf-sibling-pill ${s.tone_class} is-current"
                            } else {
                                "portico-wf-sibling-pill ${s.tone_class}"
                            }
                        Html.a(
                            [
                                Attr.class(cls),
                                Attr.href(s.href),
                                Attr.data("sibling-instance", s.instance_id),
                                if s.is_current { Attr.attr("aria-current", "page") } else { Attr.none({}) },
                            ],
                            [
                                Html.span([Attr.class("mono")], [Html.text(s.branch_id)]),
                                Html.span([Attr.class("portico-wf-sibling-status")], [Html.text(s.status_label)]),
                            ],
                        )
                    })
                Html.div(
                    [Attr.class("portico-wf-sibling-bar"), Attr.role("navigation"), Attr.aria_label("Sibling sub-workflow branches")],
                    sib_pills,
                )
            }

        Html.aside(
            [
                Attr.class("portico-wf-parent-banner"),
                    Attr.data("wf-parent-banner", "true"),
                    Attr.data("parent-instance-id", bn.parent_id),
                    Attr.aria_label("Parent Change Bundle Context"),
                ],
                [
                    Html.div(
                        [Attr.class("portico-wf-parent-banner-top")],
                        [
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px"), Attr.style("align-items", "center")],
                                [
                                    Html.span([Attr.class("pill pill-accent")], [Html.text("SUB-WORKFLOW")]),
                                    Html.strong(
                                        [Attr.class("portico-wf-parent-banner-title")],
                                        [
                                            Html.text("Part of Change Bundle "),
                                            Html.span([Attr.class("mono")], [Html.text(bn.parent_id)]),
                                            Html.text(" (${bn.done_count.to_str()}/${bn.total_count.to_str()} branches complete)"),
                                        ],
                                    ),
                                    branch_chip,
                                ],
                            ),
                            Html.a([Attr.class("btn btn-sm btn-primary"), Attr.href(bn.parent_href)], [Html.text("↑ View Parent Bundle")]),
                        ],
                    ),
                    sib_row,
                ],
            )
    }

    render_child_parent_banner_html : ChildParentBanner -> Str
    render_child_parent_banner_html = |bn|
        Html.to_html(child_parent_banner_vnode(bn))

    workflow_defs_grid_vnodes : List(WorkflowDefCard) -> List(Html.VNode({}))
    workflow_defs_grid_vnodes = |defs| {
        if defs.len() == 0 {
                [Html.div([Attr.class("portico-card text-muted"), Attr.style("grid-column", "span 12"), Attr.style("font-size", "13px")], [Html.text("No workflow definitions are registered for this tenant yet.")])]
            } else {
                defs
                |> List.map(|d| {
                    dag_children =
                        if d.steps.len() == 0 {
                            [Html.span([Attr.class("text-muted")], [Html.text("No DAG steps defined.")])]
                        } else {
                            d.steps
                            |> List.map(|st| {
                                badge_nodes =
                                    st.badges
                                    |> List.map(|bg|
                                        Html.span(
                                            [
                                                Attr.class(bg.css_class),
                                                if bg.title == "" { Attr.none({}) } else { Attr.title(bg.title) },
                                            ],
                                            [Html.text(bg.label)],
                                        )
                                    )
                                node_box = Html.div(
                                    [Attr.class("portico-wf-dag-step ${st.kind_tone}"), Attr.data("dag-step", st.step_id)],
                                    [
                                        Html.div([Attr.class("portico-wf-dag-kind")], [Html.text(st.kind_label)]),
                                        Html.div([Attr.class("portico-wf-dag-label")], [Html.text(st.step_title)]),
                                        if st.badges.len() == 0 {
                                            Html.none({})
                                        } else {
                                            Html.div([Attr.class("portico-wf-dag-badges")], badge_nodes)
                                        },
                                    ],
                                )
                                if st.has_arrow {
                                    Html.fragment([
                                        node_box,
                                        Html.span([Attr.class("portico-wf-dag-arrow"), Attr.attr("aria-hidden", "true")], [Html.text("→")]),
                                    ])
                                } else {
                                    node_box
                                }
                            })
                        }
                    adt_count_pill =
                        if d.typed_adt_count > 0 {
                            Html.span([Attr.class("pill pill-success mono")], [Html.text("${d.typed_adt_count.to_str()} Typed ADTs")])
                        } else {
                            Html.none({})
                        }
                    schema_inspector_node =
                        if d.start_form_fields.len() == 0 {
                            Html.none({})
                        } else {
                            field_rows =
                                d.start_form_fields
                                |> List.map(|f| {
                                    adt_pill_cls = if f.is_typed_adt { "pill pill-accent mono" } else { "pill mono" }
                                    req_node =
                                        if f.required {
                                            Html.span([Attr.class("pill pill-warning mono")], [Html.text("required")])
                                        } else {
                                            Html.span([Attr.class("text-muted mono"), Attr.style("font-size", "11px")], [Html.text("optional")])
                                        }
                                    branch_node =
                                        if f.is_conditional and f.branch_label != "" {
                                            Html.span([Attr.class("pill pill-info mono")], [Html.text("when: ${f.branch_label}")])
                                        } else if f.is_conditional {
                                            Html.span([Attr.class("pill pill-info mono")], [Html.text("conditional")])
                                        } else {
                                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px")], [Html.text("always")])
                                        }
                                    Html.keyed(
                                        "tr",
                                        "fld-${d.def_id}-${f.key}",
                                        [],
                                        [
                                            Html.td([Attr.class("mono"), Attr.style("font-size", "11.5px")], [Html.text(f.key)]),
                                            Html.td([Attr.style("font-size", "12px")], [Html.text(f.label)]),
                                            Html.td([], [Html.span([Attr.class(adt_pill_cls)], [Html.text(f.adt_type)])]),
                                            Html.td([], [req_node]),
                                            Html.td([], [branch_node]),
                                        ],
                                    )
                                })
                            Html.node(
                                "details",
                                [
                                    Attr.class("portico-disclosure"),
                                    Attr.style("margin-top", "10px"),
                                    Attr.data("wf-schema-inspector", d.def_id),
                                ],
                                [
                                    Html.node(
                                        "summary",
                                        [Attr.class("portico-disclosure-summary"), Attr.style("padding", "6px 10px")],
                                        [
                                            Html.span(
                                                [Attr.class("portico-disclosure-lead")],
                                                [
                                                    Html.span([Attr.class("portico-disclosure-title"), Attr.style("font-size", "12px")], [Html.text("Typed Start Form Schema")]),
                                                ],
                                            ),
                                            Html.span(
                                                [Attr.class("portico-disclosure-meta")],
                                                [
                                                    Html.span([Attr.class("pill mono")], [Html.text("${d.start_form_fields.len().to_str()} fields · ${d.typed_adt_count.to_str()} ADTs")]),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("portico-disclosure-body"), Attr.style("padding", "8px 10px")],
                                        [
                                            Html.div(
                                                [Attr.class("portico-health-matrix")],
                                                [
                                                    Html.table(
                                                        [Attr.aria_label("Typed form fields for ${d.title}")],
                                                        [
                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Field Key")]), Html.th([], [Html.text("Label")]), Html.th([], [Html.text("ADT / Kind")]), Html.th([], [Html.text("Constraint")]), Html.th([], [Html.text("Visibility")])])]),
                                                            Html.tbody([], field_rows),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            )
                        }
                    Html.keyed(
                        "article",
                        "wfdef-${d.def_id}",
                        [Attr.class("portico-wf-def-card"), Attr.data("workflow-def", d.def_id), Attr.data("wf-def-roc-ssr", "true")],
                        [
                            Html.div(
                                [Attr.class("portico-wf-def-card-head")],
                                [
                                    Html.div(
                                        [Attr.class("w-stack"), Attr.style("gap", "4px"), Attr.style("min-width", "0")],
                                        [
                                            Html.div(
                                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                                [
                                                    Html.h3([Attr.class("portico-wf-def-title")], [Html.text(d.title)]),
                                                    Html.span([Attr.class("pill mono")], [Html.text(d.def_id)]),
                                                    Html.span([Attr.class("pill pill-accent mono")], [Html.text("v${d.version.to_str()}")]),
                                                    Html.span([Attr.class("pill mono")], [Html.text(d.owner_slice)]),
                                                    adt_count_pill,
                                                ],
                                            ),
                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "12.5px")], [Html.text(d.description)]),
                                        ],
                                    ),
                                    Html.button(
                                        [
                                            Attr.type_("button"),
                                            Attr.class("btn btn-sm btn-primary"),
                                            Attr.data("start-workflow", d.def_id),
                                            Attr.disabled(d.start_disabled),
                                        ],
                                        [Html.text("Start Workflow")],
                                    ),
                                ],
                            ),
                            Html.div([Attr.class("portico-wf-dag"), Attr.aria_label("Workflow DAG for ${d.title}")], dag_children),
                            schema_inspector_node,
                        ],
                    )
                })
            }
    }

    render_workflow_defs_grid_html : List(WorkflowDefCard) -> Str
    render_workflow_defs_grid_html = |defs|
        Html.to_html(Html.fragment(workflow_defs_grid_vnodes(defs)))

    console_timers_tbody_vnode : List(ConsoleTimerRow) -> Html.VNode({})
    console_timers_tbody_vnode = |timers| {
        rows =
            if timers.len() == 0 {
                [Html.tr([], [Html.td([Attr.colspan(6), Attr.class("text-muted")], [Html.text("No active SLA or delay timers are currently scheduled.")])])]
            } else {
                timers
                |> List.map(|tm|
                    Html.keyed(
                        "tr",
                        "ctm-${tm.instance_id}-${tm.task_label}-${tm.tier.to_str()}",
                        [],
                        [
                            Html.td([Attr.class("mono")], [Html.a([Attr.class("portico-kpi-link"), Attr.href(tm.inspect_href)], [Html.text(tm.instance_id)])]),
                            Html.td([], [Html.text(tm.def_title)]),
                            Html.td([Attr.class("mono")], [Html.text(tm.task_label)]),
                            Html.td([], [Html.span([Attr.class("pill pill-accent")], [Html.text(tm.kind)])]),
                            Html.td([Attr.class("mono")], [Html.text("T${tm.tier.to_str()}")]),
                            Html.td(
                                [],
                                [
                                    Html.span(
                                        [Attr.class("portico-sla-badge${tm.sla_urgency_class}"), Attr.data("due-unix", tm.fire_at_unix.to_str())],
                                        [Html.text(tm.sla_label)],
                                    ),
                                ],
                            ),
                        ],
                    )
                )
            }
        Html.tbody([Attr.data("wf-timers-roc-ssr", "true")], rows)
    }

    render_console_timers_tbody_html : List(ConsoleTimerRow) -> Str
    render_console_timers_tbody_html = |timers|
        Html.to_html(console_timers_tbody_vnode(timers))

    SvgDagEdge : {
        from_id : Str,
        to_id : Str,
        edge_class : Str,
        path_d : Str,
        marker_id : Str,
    }

    SvgDagChildPill : {
        child_href : Str,
        child_instance_id : Str,
        branch_id : Str,
        branch_label : Str,
        svg_status : Str,
        tone_class : Str,
        aria_label : Str,
        title_tooltip : Str,
        py : U64,
        pw : U64,
        status_x : U64,
        pill_h : U64,
    }

    SvgDagNode : {
        step_id : Str,
        status : Str,
        status_label : Str,
        kind_pill : Str,
        is_subwf_fork : Bool,
        is_escalated : Bool,
        x : U64,
        y : U64,
        width : U64,
        height : U64,
        pill_w : U64,
        badge_cx : U64,
        badge_kind : Str,
        badge_path_d : Str,
        short_title : Str,
        aria_label : Str,
        title_tooltip : Str,
        fork_progress_label : Str,
        child_pills : List(SvgDagChildPill),
    }

    SvgDagDiagram : {
        width : U64,
        height : U64,
        aria_label : Str,
        edges : List(SvgDagEdge),
        nodes : List(SvgDagNode),
    }

    render_svg_dag_marker : Str, Str -> Html.VNode({})
    render_svg_dag_marker = |marker_id, tone_cls|
        Html.node(
            "marker",
            [
                Attr.id(marker_id),
                Attr.class("portico-wf-svg-marker ${tone_cls}"),
                Attr.view_box("0 0 10 10"),
                Attr.attr("refX", "9"),
                Attr.attr("refY", "5"),
                Attr.attr("markerWidth", "7"),
                Attr.attr("markerHeight", "7"),
                Attr.attr("orient", "auto-start-reverse"),
            ],
            [Html.path([Attr.attr("d", "M 0 1.5 L 10 5 L 0 8.5 z")], [])],
        )

    render_svg_dag_badge : SvgDagNode -> Html.VNode({})
    render_svg_dag_badge = |node|
        if node.badge_kind == "completed" {
            Html.g(
                [Attr.class("portico-wf-svg-badge is-completed"), Attr.attr("aria-hidden", "true")],
                [
                    Html.circle([Attr.attr("cx", node.badge_cx.to_str()), Attr.attr("cy", "18"), Attr.attr("r", "9")], []),
                    Html.path(
                        [
                            Attr.attr("d", node.badge_path_d),
                            Attr.attr("fill", "none"),
                            Attr.attr("stroke-width", "2"),
                            Attr.attr("stroke-linecap", "round"),
                            Attr.attr("stroke-linejoin", "round"),
                        ],
                        [],
                    ),
                ],
            )
        } else if node.badge_kind == "escalated" {
            Html.g(
                [Attr.class("portico-wf-svg-badge is-escalated"), Attr.attr("aria-hidden", "true")],
                [
                    Html.circle([Attr.attr("cx", node.badge_cx.to_str()), Attr.attr("cy", "18"), Attr.attr("r", "8")], []),
                    Html.svg_text(
                        [
                            Attr.attr("x", node.badge_cx.to_str()),
                            Attr.attr("y", "21.5"),
                            Attr.attr("text-anchor", "middle"),
                            Attr.attr("font-size", "11"),
                            Attr.attr("font-weight", "700"),
                        ],
                        [Html.text("!")],
                    ),
                ],
            )
        } else if node.badge_kind == "active" {
            Html.g(
                [Attr.class("portico-wf-svg-badge is-active"), Attr.attr("aria-hidden", "true")],
                [Html.circle([Attr.attr("cx", node.badge_cx.to_str()), Attr.attr("cy", "18"), Attr.attr("r", "5")], [])],
            )
        } else if node.badge_kind == "danger" {
            Html.g(
                [Attr.class("portico-wf-svg-badge is-danger"), Attr.attr("aria-hidden", "true")],
                [
                    Html.circle([Attr.attr("cx", node.badge_cx.to_str()), Attr.attr("cy", "18"), Attr.attr("r", "8")], []),
                    Html.path(
                        [
                            Attr.attr("d", node.badge_path_d),
                            Attr.attr("fill", "none"),
                            Attr.attr("stroke-width", "1.8"),
                            Attr.attr("stroke-linecap", "round"),
                        ],
                        [],
                    ),
                ],
            )
        } else {
            Html.none({})
        }

    workflow_svg_dag_vnode : SvgDagDiagram -> Html.VNode({})
    workflow_svg_dag_vnode = |dag| {
        edge_nodes =
            dag.edges
            |> List.map(|e|
                Html.path(
                    [
                        Attr.class("portico-wf-svg-edge ${e.edge_class}"),
                        Attr.data("edge-from", e.from_id),
                        Attr.data("edge-to", e.to_id),
                        Attr.attr("d", e.path_d),
                        Attr.attr("marker-end", "url(#${e.marker_id})"),
                    ],
                    [],
                )
            )
        node_groups =
            dag.nodes
            |> List.map(|node| {
                esc_cls = if node.is_escalated { " is-escalated" } else { "" }
                badge_node = render_svg_dag_badge(node)
                if node.is_subwf_fork {
                    sub_pills =
                        if node.child_pills.len() == 0 {
                            [
                                Html.svg_text(
                                    [Attr.class("portico-wf-svg-status"), Attr.attr("x", "12"), Attr.attr("y", "84")],
                                    [Html.text("No sub-workflows spawned (${node.status_label})")],
                                ),
                            ]
                        } else {
                            node.child_pills
                            |> List.map(|cp|
                                Html.g(
                                    [
                                        Attr.class("portico-wf-svg-child-pill ${cp.tone_class}"),
                                        Attr.data("wf-child-href", cp.child_href),
                                        Attr.data("child-instance-id", cp.child_instance_id),
                                        Attr.data("branch-id", cp.branch_id),
                                        Attr.tabindex(0),
                                        Attr.role("link"),
                                        Attr.aria_label(cp.aria_label),
                                        Attr.attr("transform", "translate(12,${cp.py.to_str()})"),
                                    ],
                                    [
                                        Html.node("title", [], [Html.text(cp.title_tooltip)]),
                                        Html.rect(
                                            [
                                                Attr.class("portico-wf-svg-child-pill-bg"),
                                                Attr.attr("x", "0"),
                                                Attr.attr("y", "0"),
                                                Attr.width(cp.pw.to_str()),
                                                Attr.height(cp.pill_h.to_str()),
                                                Attr.attr("rx", "6"),
                                                Attr.attr("ry", "6"),
                                            ],
                                            [],
                                        ),
                                        Html.svg_text(
                                            [Attr.class("portico-wf-svg-child-branch"), Attr.attr("x", "10"), Attr.attr("y", "18")],
                                            [Html.text(cp.branch_label)],
                                        ),
                                        Html.svg_text(
                                            [
                                                Attr.class("portico-wf-svg-child-status"),
                                                Attr.attr("x", cp.status_x.to_str()),
                                                Attr.attr("y", "18"),
                                                Attr.attr("text-anchor", "end"),
                                            ],
                                            [Html.text(cp.svg_status)],
                                        ),
                                    ],
                                )
                            )
                        }
                    Html.g(
                        [
                            Attr.class("portico-wf-svg-node portico-wf-svg-subwf-fork is-${node.status}${esc_cls}"),
                            Attr.data("svg-step-id", node.step_id),
                            Attr.data("svg-kind", "sub_workflow_fork"),
                            Attr.data("svg-status", node.status),
                            Attr.tabindex(0),
                            Attr.role("group"),
                            Attr.aria_label(node.aria_label),
                            Attr.attr("transform", "translate(${node.x.to_str()},${node.y.to_str()})"),
                        ],
                        [
                            Html.node("title", [], [Html.text(node.title_tooltip)]),
                            Html.rect(
                                [
                                    Attr.class("portico-wf-svg-node-bg portico-wf-svg-fork-bg"),
                                    Attr.attr("x", "0"),
                                    Attr.attr("y", "0"),
                                    Attr.width(node.width.to_str()),
                                    Attr.height(node.height.to_str()),
                                    Attr.attr("rx", "12"),
                                    Attr.attr("ry", "12"),
                                ],
                                [],
                            ),
                            Html.rect(
                                [
                                    Attr.class("portico-wf-svg-kind-bg is-fork-accent"),
                                    Attr.attr("x", "10"),
                                    Attr.attr("y", "9"),
                                    Attr.width(node.pill_w.to_str()),
                                    Attr.height("18"),
                                    Attr.attr("rx", "4"),
                                    Attr.attr("ry", "4"),
                                ],
                                [],
                            ),
                            Html.svg_text(
                                [Attr.class("portico-wf-svg-kind-text is-fork-accent"), Attr.attr("x", "16"), Attr.attr("y", "21.5")],
                                [Html.text(node.kind_pill)],
                            ),
                            badge_node,
                            Html.svg_text(
                                [Attr.class("portico-wf-svg-title"), Attr.attr("x", "12"), Attr.attr("y", "45")],
                                [Html.text(node.short_title)],
                            ),
                            Html.svg_text(
                                [Attr.class("portico-wf-svg-status"), Attr.attr("x", "12"), Attr.attr("y", "60")],
                                [Html.text(node.fork_progress_label)],
                            ),
                            Html.fragment(sub_pills),
                        ],
                    )
                } else {
                    Html.g(
                        [
                            Attr.class("portico-wf-svg-node is-${node.status}${esc_cls}"),
                            Attr.data("svg-step-id", node.step_id),
                            Attr.data("svg-status", node.status),
                            Attr.tabindex(0),
                            Attr.role("button"),
                            Attr.aria_label(node.aria_label),
                            Attr.attr("transform", "translate(${node.x.to_str()},${node.y.to_str()})"),
                        ],
                        [
                            Html.node("title", [], [Html.text(node.title_tooltip)]),
                            Html.rect(
                                [
                                    Attr.class("portico-wf-svg-node-bg"),
                                    Attr.attr("x", "0"),
                                    Attr.attr("y", "0"),
                                    Attr.width(node.width.to_str()),
                                    Attr.height(node.height.to_str()),
                                    Attr.attr("rx", "10"),
                                    Attr.attr("ry", "10"),
                                ],
                                [],
                            ),
                            Html.rect(
                                [
                                    Attr.class("portico-wf-svg-kind-bg"),
                                    Attr.attr("x", "10"),
                                    Attr.attr("y", "9"),
                                    Attr.width(node.pill_w.to_str()),
                                    Attr.height("18"),
                                    Attr.attr("rx", "4"),
                                    Attr.attr("ry", "4"),
                                ],
                                [],
                            ),
                            Html.svg_text(
                                [Attr.class("portico-wf-svg-kind-text"), Attr.attr("x", "16"), Attr.attr("y", "21.5")],
                                [Html.text(node.kind_pill)],
                            ),
                            badge_node,
                            Html.svg_text(
                                [Attr.class("portico-wf-svg-title"), Attr.attr("x", "10"), Attr.attr("y", "45")],
                                [Html.text(node.short_title)],
                            ),
                            Html.svg_text(
                                [Attr.class("portico-wf-svg-status"), Attr.attr("x", "10"), Attr.attr("y", "63")],
                                [Html.text(node.status_label)],
                            ),
                        ],
                    )
                }
            })

        Html.div(
            [Attr.class("portico-wf-svg-dag-wrap"), Attr.data("wf-svg-dag", "true"), Attr.data("wf-svg-roc-ssr", "true")],
                [
                    Html.svg(
                        [
                            Attr.class("portico-wf-svg-dag"),
                            Attr.view_box("0 0 ${dag.width.to_str()} ${dag.height.to_str()}"),
                            Attr.width(dag.width.to_str()),
                            Attr.height(dag.height.to_str()),
                            Attr.role("img"),
                            Attr.aria_label(dag.aria_label),
                        ],
                        [
                            Html.node(
                                "defs",
                                [],
                                [
                                    render_svg_dag_marker("portico-wf-arrow", "is-pending"),
                                    render_svg_dag_marker("portico-wf-arrow-taken", "is-taken"),
                                    render_svg_dag_marker("portico-wf-arrow-skipped", "is-skipped"),
                                ],
                            ),
                            Html.g([Attr.class("portico-wf-svg-edges")], edge_nodes),
                            Html.g([Attr.class("portico-wf-svg-nodes")], node_groups),
                        ],
                    ),
                ],
            )
    }

    render_workflow_svg_dag_html : SvgDagDiagram -> Str
    render_workflow_svg_dag_html = |dag|
        Html.to_html(workflow_svg_dag_vnode(dag))

    render_workflow_svg_dag_empty_html : {} -> Str
    render_workflow_svg_dag_empty_html = |_|
        Html.to_html(
            Html.div(
                [Attr.class("portico-wf-svg-dag-wrap"), Attr.data("wf-svg-dag", "true")],
                [Html.span([Attr.class("text-muted")], [Html.text("No DAG steps available for this workflow instance.")])],
            )
        )

    # -------------------------------------------------------------------------
    # Full Page Composition: Workflow Instance Detail & Workflows Console
    # -------------------------------------------------------------------------

    WorkflowStepSummary : {
        step_id : Str,
        title : Str,
        status : Str,
        step_class : Str,
    }

    WorkflowDetailPageModel : {
        instance_id : Str,
        def_id : Str,
        def_version : U64,
        def_title : Str,
        scope_label : Str,
        status_str : Str,
        status_pill : Str,
        version : U64,
        initiator_id : Str,
        workflows_href : Str,
        home_href : Str,
        show_tick_btn : Bool,
        show_cancel_btn : Bool,
        read_only : Bool,
        has_parent_banner : Bool,
        parent_banner : ChildParentBanner,
        has_bundle_card : Bool,
        bundle_card : ChangeBundleCard,
        tasks : List(InboxTaskRow),
        has_svg_dag : Bool,
        svg_dag : SvgDagDiagram,
        steps : List(WorkflowStepSummary),
        completed_steps : U64,
        timers : List(WorkflowTimerRow),
        pretty_state_json : Str,
        events : List(WorkflowEventRow),
    }

    WorkflowsConsolePageModel : {
        store_backend : Str,
        backend_pill_cls : Str,
        scope_label : Str,
        total_defs : U64,
        active_instances : U64,
        total_instances : U64,
        open_tasks_total : U64,
        escalated_tasks_total : U64,
        caller_open_cnt : U64,
        completed_instances : U64,
        tasks_tone : Str,
        esc_pill_cls : Str,
        can_tick_timers : Bool,
        read_only : Bool,
        has_focused_parent_banner : Bool,
        focused_parent_banner : ChildParentBanner,
        bundle_cards : List(ChangeBundleCard),
        instance_rows : List(WorkflowInstanceRow),
        instances_state : WorkflowInstancesState,
        defs : List(WorkflowDefCard),
        console_timers : List(ConsoleTimerRow),
        adt_catalog : List(AdtLibraryEntry),
    }

    wf_disclosure_card : Str, Str, Str, Str, List(Html.VNode({})) -> Html.VNode({})
    wf_disclosure_card = |kind_attr, title_txt, subtitle_txt, meta_txt, body_nodes|
        Html.node(
            "details",
            [Attr.class("portico-card portico-disclosure"), Attr.data("wf-disclosure", kind_attr)],
            [
                Html.node(
                    "summary",
                    [Attr.class("portico-disclosure-summary")],
                    [
                        Html.span(
                            [Attr.class("portico-disclosure-lead")],
                            [
                                Html.span([Attr.class("portico-disclosure-title")], [Html.text(title_txt)]),
                                Html.span([Attr.class("portico-disclosure-subtitle")], [Html.text(subtitle_txt)]),
                            ],
                        ),
                        Html.span([Attr.class("portico-disclosure-meta")], [Html.span([Attr.class("pill mono")], [Html.text(meta_txt)])]),
                    ],
                ),
                Html.div([Attr.class("portico-disclosure-body w-stack")], body_nodes),
            ],
        )

    render_workflow_detail_page_html : WorkflowDetailPageModel -> Str
    render_workflow_detail_page_html = |m| {
        parent_node = if m.has_parent_banner { child_parent_banner_vnode(m.parent_banner) } else { Html.none({}) }
        bundle_node = if m.has_bundle_card { change_bundle_card_vnode(m.bundle_card) } else { Html.none({}) }
        tick_node =
            if m.show_tick_btn {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("btn btn-sm"),
                        Attr.data("workflow-timer-tick", "true"),
                        Attr.data("advance-secs", "3600"),
                        Attr.disabled(m.read_only),
                    ],
                    [Html.text("Simulate SLA +1h")],
                )
            } else {
                Html.none({})
            }
        cancel_node =
            if m.show_cancel_btn {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("btn btn-sm btn-danger"),
                        Attr.data("cancel-workflow-instance", m.instance_id),
                        Attr.disabled(m.read_only),
                    ],
                    [Html.text("Cancel Workflow")],
                )
            } else {
                Html.none({})
            }
        task_nodes =
            if m.tasks.len() == 0 {
                [Html.div([Attr.class("text-muted"), Attr.style("font-size", "13px")], [Html.text("No human tasks have been materialized for this workflow instance.")])]
            } else {
                m.tasks |> List.map(render_inbox_task_row)
            }
        dag_node =
            if m.has_svg_dag {
                workflow_svg_dag_vnode(m.svg_dag)
            } else {
                Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("No DAG nodes to render.")])
            }
        stepper_nodes =
            m.steps
            |> List.map(|st|
                Html.span(
                    [Attr.class("portico-wf-step-pill${st.step_class}"), Attr.data("step-id", st.step_id), Attr.data("step-status", st.status)],
                    [Html.strong([], [Html.text(st.title)]), Html.text(" "), Html.span([Attr.class("mono")], [Html.text("(${st.status})")])],
                )
            )
        Html.to_html(
            Html.div(
                [
                    Attr.class("w-stack"),
                    Attr.style("gap", "12px"),
                    Attr.data("screen", "workflow-detail"),
                    Attr.data("instance-id", m.instance_id),
                    Attr.data("wf-detail-roc-ssr", "true"),
                ],
                [
                    parent_node,
                    Html.div([Attr.class("w-inline"), Attr.style("gap", "8px")], [Html.a([Attr.class("btn btn-sm"), Attr.href(m.workflows_href)], [Html.text("← All Workflows")])]),
                    Html.node(
                        "header",
                        [Attr.class("portico-catalog-header-bar portico-page-header-bar"), Attr.aria_label("Workflow Instance Summary")],
                        [
                            Html.div(
                                [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                                [
                                    Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text(m.def_title)]),
                                    Html.span([Attr.class("pill ${m.status_pill}")], [Html.text(m.status_str)]),
                                    Html.div(
                                        [Attr.class("portico-catalog-stats portico-page-stats")],
                                        [
                                            Html.span([Attr.class("portico-cat-stat mono")], [Html.text(m.instance_id)]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat mono")], [Html.text("${m.def_id} v${m.def_version.to_str()}")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.text("rev ${m.version.to_str()} · initiator ${m.initiator_id}")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.text("Scope: ${m.scope_label}")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                                [
                                    tick_node,
                                    cancel_node,
                                    Html.a([Attr.class("btn btn-sm"), Attr.href(m.home_href)], [Html.text("Back to Home")]),
                                ],
                            ),
                        ],
                    ),
                    bundle_node,
                    Html.section(
                        [Attr.class("portico-wf-inbox"), Attr.attr("aria-labelledby", "portico-wf-detail-tasks")],
                        [
                            Html.div(
                                [Attr.class("portico-wf-inbox-header")],
                                [
                                    Html.h2([Attr.id("portico-wf-detail-tasks"), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("Workflow Tasks")]),
                                    Html.span([Attr.class("pill mono")], [Html.text("${m.tasks.len().to_str()} total")]),
                                ],
                            ),
                            Html.div([Attr.class("portico-wf-task-list")], task_nodes),
                        ],
                    ),
                    wf_disclosure_card(
                        "dag",
                        "Workflow DAG & Stepper",
                        "Interactive execution graph and step transition history",
                        "${m.completed_steps.to_str()}/${m.steps.len().to_str()} steps",
                        [
                            dag_node,
                            Html.div([Attr.class("portico-wf-stepper"), Attr.aria_label("Workflow DAG Steps")], stepper_nodes),
                        ],
                    ),
                    wf_disclosure_card(
                        "timers",
                        "Scheduled SLA & Delay Timers",
                        "Escalation deadlines and durable sleep timers for this instance",
                        "${m.timers.len().to_str()} timers",
                        [
                            Html.div(
                                [Attr.class("portico-health-matrix")],
                                [
                                    Html.table(
                                        [Attr.aria_label("Scheduled Workflow Timers")],
                                        [
                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Timer ID")]), Html.th([], [Html.text("Kind")]), Html.th([], [Html.text("Tier")]), Html.th([], [Html.text("Schedule")]), Html.th([], [Html.text("Status")])])]),
                                            Html.tbody([], detail_timers_vnodes(m.timers)),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    wf_disclosure_card(
                        "state",
                        "Current Workflow State JSON",
                        "Serialized durable execution state snapshot",
                        "JSON",
                        [
                            Html.node(
                                "pre",
                                [
                                    Attr.class("mono"),
                                    Attr.data("code-lang", "json"),
                                    Attr.style("margin", "0"),
                                    Attr.style("padding", "12px"),
                                    Attr.style("border-radius", "var(--radius-md)"),
                                    Attr.style("background", "var(--bg-subtle)"),
                                    Attr.style("overflow-x", "auto"),
                                    Attr.style("font-size", "12px"),
                                ],
                                [Html.text(m.pretty_state_json)],
                            ),
                        ],
                    ),
                    wf_disclosure_card(
                        "events",
                        "Append-Only Workflow Event Timeline",
                        "Tamper-evident audit ledger of transitions and approvals",
                        "${m.events.len().to_str()} events",
                        [Html.node("ol", [Attr.class("portico-wf-timeline")], detail_events_vnodes(m.events))],
                    ),
                ],
            )
        )
    }

    wf_sla_tick_controls : Bool, Bool -> Html.VNode({})
    wf_sla_tick_controls = |can_tick, read_only|
        if can_tick {
            Html.div(
                [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                [
                    Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("workflow-timer-tick", "true"), Attr.data("advance-secs", "7200"), Attr.disabled(read_only)], [Html.text("Advance SLA +2h")]),
                    Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("workflow-timer-tick", "true"), Attr.data("advance-secs", "86400"), Attr.disabled(read_only)], [Html.text("Advance SLA +24h")]),
                ],
            )
        } else {
            Html.none({})
        }

    render_workflows_console_page_html : WorkflowsConsolePageModel -> Str
    render_workflows_console_page_html = |m| {
        parent_node = if m.has_focused_parent_banner { child_parent_banner_vnode(m.focused_parent_banner) } else { Html.none({}) }
        bundle_section_node =
            if m.bundle_cards.len() == 0 {
                Html.none({})
            } else {
                Html.div(
                    [Attr.class("portico-wf-bundle-stack"), Attr.aria_label("Change Bundle Workflows")],
                    m.bundle_cards |> List.map(change_bundle_card_vnode),
                )
            }
        sla_controls = wf_sla_tick_controls(m.can_tick_timers, m.read_only)

        Html.to_html(
            Html.div(
                [
                    Attr.class("w-stack"),
                    Attr.style("gap", "18px"),
                    Attr.data("screen", "workflows-console"),
                    Attr.data("wf-console-roc-ssr", "true"),
                ],
                [
                    parent_node,
                    Html.node(
                        "header",
                        [
                            Attr.class("portico-catalog-header-bar portico-page-header-bar"),
                            Attr.aria_label("Durable Workflows Console Overview"),
                            Attr.title("Launch validated workflow definitions, inspect live DAG state, enforce Separation of Duties, and monitor SLA escalations."),
                        ],
                        [
                            Html.div(
                                [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                                [
                                    Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text("Durable Workflows Console")]),
                                    Html.div(
                                        [Attr.class("portico-catalog-stats portico-page-stats"), Attr.aria_label("Workflow Engine Key Metrics")],
                                        [
                                            Html.span([Attr.class("portico-cat-stat"), Attr.title("${m.total_instances.to_str()} total instances")], [
                                                Html.span([Attr.class("portico-cat-stat-dot is-healthy"), Attr.attr("aria-hidden", "true")], []),
                                                Html.strong([Attr.class("mono")], [Html.text(m.active_instances.to_str())]),
                                                Html.text(" active"),
                                                Html.span([Attr.class("portico-cat-stat-sub")], [Html.text("(${m.total_instances.to_str()} total)")]),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat"), Attr.title("${m.caller_open_cnt.to_str()} assigned to you · ${m.escalated_tasks_total.to_str()} escalated")], [
                                                Html.span([Attr.class(if m.escalated_tasks_total > 0 { "portico-cat-stat-dot is-watch" } else { "portico-cat-stat-dot is-healthy" }), Attr.attr("aria-hidden", "true")], []),
                                                Html.strong([Attr.class("mono"), Attr.data("workflow-open-count", "true")], [Html.text(m.open_tasks_total.to_str())]),
                                                Html.text(" open tasks"),
                                                Html.span([Attr.class("portico-cat-stat-sub")], [Html.text("(${m.caller_open_cnt.to_str()} yours)")]),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.strong([Attr.class("mono")], [Html.text(m.completed_instances.to_str())]),
                                                Html.text(" completed"),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [
                                                Html.strong([Attr.class("mono")], [Html.text(m.total_defs.to_str())]),
                                                Html.text(" definitions"),
                                            ]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat")], [Html.text("Scope: ${m.scope_label}")]),
                                            Html.span([Attr.class("pill ${m.backend_pill_cls} mono portico-dev-only"), Attr.data("workflow-store-backend", m.store_backend), Attr.data("dev-only", "store-backend")], [Html.text("store: ${m.store_backend}")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                                [
                                    Html.a([Attr.class("btn btn-sm btn-primary"), Attr.href("#portico-wf-catalog")], [Html.text("Start New Workflow (${m.total_defs.to_str()})")]),
                                    sla_controls,
                                ],
                            ),
                        ],
                    ),
                    Html.section(
                        [Attr.class("portico-wf-inbox"), Attr.attr("aria-labelledby", "portico-wf-instances-heading"), Attr.data("wf-instances-section", "true")],
                        [
                            bundle_section_node,
                            render_instances_region(m.instance_rows, m.instances_state),
                        ],
                    ),
                    Html.node(
                        "details",
                        [
                            Attr.id("portico-wf-catalog"),
                            Attr.class("portico-card portico-disclosure"),
                            Attr.data("wf-catalog-section", "true"),
                            Attr.data("wf-console-disclosure", "catalog"),
                        ],
                        [
                            Html.node(
                                "summary",
                                [Attr.class("portico-disclosure-summary")],
                                [
                                    Html.span(
                                        [Attr.class("portico-disclosure-lead")],
                                        [
                                            Html.span([Attr.class("portico-disclosure-title")], [Html.text("Workflow Definitions Catalog")]),
                                            Html.span([Attr.class("portico-disclosure-subtitle")], [Html.text("Validated DAG definitions with node kinds, SoD guards, SLA policies, and one-click launch")]),
                                        ],
                                    ),
                                    Html.span([Attr.class("portico-disclosure-meta")], [Html.span([Attr.class("pill mono")], [Html.text("${m.total_defs.to_str()} definitions")])]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-disclosure-body w-stack")],
                                [Html.div([Attr.class("portico-wf-def-grid")], workflow_defs_grid_vnodes(m.defs))],
                            ),
                        ],
                    ),
                    Html.node(
                        "details",
                        [
                            Attr.class("portico-card portico-disclosure portico-ui-debug"),
                            Attr.data("wf-adt-catalog", "true"),
                            Attr.data("wf-console-disclosure", "adt-library"),
                        ],
                        [
                            Html.node(
                                "summary",
                                [Attr.class("portico-disclosure-summary")],
                                [
                                    Html.span(
                                        [Attr.class("portico-disclosure-lead")],
                                        [
                                            Html.span([Attr.class("portico-disclosure-title")], [Html.text("Typed ADT Forms Library")]),
                                            Html.span([Attr.class("portico-disclosure-subtitle")], [Html.text("Single-source-of-truth Pure-Roc & Rust Algebraic Data Types bound to capability-enforced form inputs across workflow & portal screens")]),
                                        ],
                                    ),
                                    Html.span([Attr.class("portico-disclosure-meta")], [Html.span([Attr.class("pill pill-success mono")], [Html.text("${m.adt_catalog.len().to_str()} Domain ADTs")])]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-disclosure-body w-stack")],
                                [
                                    Html.div(
                                        [Attr.class("portico-health-matrix")],
                                        [
                                            Html.table(
                                                [Attr.aria_label("Typed ADT Domain Input Catalog")],
                                                [
                                                    Html.thead(
                                                        [],
                                                        [
                                                            Html.tr(
                                                                [],
                                                                [
                                                                    Html.th([], [Html.text("Domain ADT")]),
                                                                    Html.th([], [Html.text("Roc / Rust Signature")]),
                                                                    Html.th([], [Html.text("Hydration API")]),
                                                                    Html.th([], [Html.text("Bound Fields")]),
                                                                    Html.th([], [Html.text("Workflows")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.tbody(
                                                        [],
                                                        m.adt_catalog
                                                        |> List.map(|entry|
                                                            Html.keyed(
                                                                "tr",
                                                                "adt-${entry.adt_name}",
                                                                [Attr.data("adt-entry", entry.adt_name)],
                                                                [
                                                                    Html.td(
                                                                        [],
                                                                        [
                                                                            Html.div([Attr.class("w-stack"), Attr.style("gap", "2px")], [
                                                                                Html.span([Attr.class("pill pill-accent mono")], [Html.text(entry.adt_name)]),
                                                                                Html.span([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text(entry.description)]),
                                                                            ]),
                                                                        ],
                                                                    ),
                                                                    Html.td([Attr.class("mono"), Attr.style("font-size", "11.5px")], [Html.text(entry.roc_signature)]),
                                                                    Html.td([Attr.class("mono"), Attr.style("font-size", "11.5px")], [Html.text(entry.option_api)]),
                                                                    Html.td([Attr.class("mono")], [Html.text(entry.bound_field_count.to_str())]),
                                                                    Html.td([Attr.class("mono")], [Html.text(entry.workflow_count.to_str())]),
                                                                ],
                                                            )
                                                        ),
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    Html.node(
                        "details",
                        [
                            Attr.class("portico-card portico-disclosure"),
                            Attr.data("wf-schema-playground", "true"),
                            Attr.data("wf-console-disclosure", "schema-playground"),
                        ],
                        [
                            Html.node(
                                "summary",
                                [Attr.class("portico-disclosure-summary")],
                                [
                                    Html.span(
                                        [Attr.class("portico-disclosure-lead")],
                                        [
                                            Html.span([Attr.class("portico-disclosure-title")], [Html.text("Interactive ADT Form Schema Playground")]),
                                            Html.span([Attr.class("portico-disclosure-subtitle")], [Html.text("Load any Domain ADT preset or edit FormSchema JSON live to preview <portico-workflow-form>, test validation, and inspect canonical payloads (dry-run)")]),
                                        ],
                                    ),
                                    Html.span([Attr.class("portico-disclosure-meta")], [Html.span([Attr.class("pill pill-accent mono")], [Html.text("Dry-Run Preview")])]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-disclosure-body w-stack"), Attr.style("gap", "12px")],
                                [
                                    Html.div(
                                        [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                                        [
                                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Presets:")]),
                                            Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("wf-pg-preset", "sla_cert")], [Html.text("TaxonomyScope + Period + SLA Scope")]),
                                            Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("wf-pg-preset", "schema_diff")], [Html.text("AssetRef + SchemaTarget + Classification")]),
                                            Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("wf-pg-preset", "sla_semver")], [Html.text("SlaTarget + SemVer + PartitionKey")]),
                                            Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("wf-pg-preset", "agent_obo")], [Html.text("DelegationRef + ActionScopes + SliceRef")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.style("display", "grid"), Attr.style("grid-template-columns", "repeat(auto-fit, minmax(320px, 1fr))"), Attr.style("gap", "14px"), Attr.style("align-items", "start")],
                                        [
                                            Html.div(
                                                [Attr.class("w-stack"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [Attr.class("w-row"), Attr.style("align-items", "center")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("FormSchema JSON")]),
                                                            Html.span([Attr.id("wf-pg-status"), Attr.class("pill mono")], [Html.text("Ready")]),
                                                        ],
                                                    ),
                                                    Html.node(
                                                        "textarea",
                                                        [
                                                            Attr.id("wf-pg-schema-input"),
                                                            Attr.class("portico-wf-control mono"),
                                                            Attr.attr("rows", "16"),
                                                            Attr.aria_label("Editable FormSchema JSON"),
                                                        ],
                                                        [],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("gap", "8px")],
                                                        [
                                                            Html.button([Attr.type_("button"), Attr.id("wf-pg-render-btn"), Attr.class("btn btn-sm btn-primary")], [Html.text("Render Live Preview")]),
                                                            Html.button([Attr.type_("button"), Attr.id("wf-pg-format-btn"), Attr.class("btn btn-sm")], [Html.text("Format JSON")]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("w-stack"), Attr.style("gap", "10px")],
                                                [
                                                    Html.div([Attr.id("wf-pg-preview-host")], []),
                                                    Html.div(
                                                        [Attr.class("w-card w-stack"), Attr.style("gap", "6px"), Attr.style("padding", "10px 12px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "11.5px"), Attr.style("font-weight", "600"), Attr.class("text-muted")], [Html.text("Validated Canonical ADT Payload (JSON)")]),
                                                            Html.node("pre", [Attr.id("wf-pg-payload-out"), Attr.class("mono"), Attr.style("margin", "0"), Attr.style("font-size", "11.5px"), Attr.style("white-space", "pre-wrap"), Attr.style("word-break", "break-word")], [Html.text("Click \"Validate & Inspect JSON\" in the preview form to emit the validated payload.")]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    Html.node(
                        "details",
                        [
                            Attr.class("portico-card portico-disclosure"),
                            Attr.data("wf-sla-section", "true"),
                            Attr.data("wf-console-disclosure", "sla"),
                        ],
                        [
                            Html.node(
                                "summary",
                                [Attr.class("portico-disclosure-summary")],
                                [
                                    Html.span(
                                        [Attr.class("portico-disclosure-lead")],
                                        [
                                            Html.span([Attr.class("portico-disclosure-title")], [Html.text("SLA & Escalation Monitor")]),
                                            Html.span([Attr.class("portico-disclosure-subtitle")], [Html.text("Active scheduled reminders, escalation tiers, and expiration timers across running workflows")]),
                                        ],
                                    ),
                                    Html.span([Attr.class("portico-disclosure-meta")], [Html.span([Attr.class("pill mono")], [Html.text("${m.console_timers.len().to_str()} pending")])]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-disclosure-body w-stack")],
                                [
                                    sla_controls,
                                    Html.div(
                                        [Attr.class("portico-health-matrix")],
                                        [
                                            Html.table(
                                                [Attr.aria_label("Active SLA and Escalation Timers")],
                                                [
                                                    Html.thead([], [Html.tr([], [Html.th([], [Html.text("Instance")]), Html.th([], [Html.text("Workflow")]), Html.th([], [Html.text("Task")]), Html.th([], [Html.text("Timer Kind")]), Html.th([], [Html.text("Tier")]), Html.th([], [Html.text("Countdown")])])]),
                                                    console_timers_tbody_vnode(m.console_timers),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        )
    }
}

expect {
    r1 = {
        instance_id: "wf-1001",
        inspect_href: "/workflows/wf-1001?principal=alice",
        def_id: "dataset_access_approval",
        def_title: "Dataset Access Approval",
        status: "Waiting",
        status_lower: "waiting",
        status_pill: "pill-primary",
        version: 2,
        initiator_id: "bob",
        scope_label: "Global",
        open_task_count: 1,
        active_assignees: "data_owner",
        review_task_id: "task-1001",
        is_active: True,
        is_mine: True,
        has_escalated: False,
        is_expired: False,
        is_bundle: False,
        bundle_badge_text: "",
        parent_instance_id: "",
        parent_href: "",
        parent_progress_text: "",
        context_summary: "dataset=core.orders",
        search_hay: "wf-1001 dataset access approval bob waiting core.orders",
    }
    r2 = {
        instance_id: "wf-1002",
        inspect_href: "/workflows/wf-1002?principal=alice",
        def_id: "sla_change_approval",
        def_title: "SLA Change Approval",
        status: "Completed",
        status_lower: "completed",
        status_pill: "pill-success",
        version: 3,
        initiator_id: "elena",
        scope_label: "Risk",
        open_task_count: 0,
        active_assignees: "",
        review_task_id: "",
        is_active: False,
        is_mine: False,
        has_escalated: False,
        is_expired: False,
        is_bundle: False,
        bundle_badge_text: "",
        parent_instance_id: "wf-bundle-9",
        parent_href: "/workflows/wf-bundle-9?principal=alice",
        parent_progress_text: "2/3 branches complete · sla",
        context_summary: "",
        search_hay: "wf-1002 sla change approval elena completed wf-bundle-9",
    }
    st = {
        tenant_id: "default",
        active_filter: "all",
        query: "",
        query_lower: "",
        caller_open_count: 1,
        active_count: 1,
        escalated_count: 0,
        completed_count: 1,
        fragment_base: "/api/workflows/fragments/instances?principal=alice",
    }
    h_all = WorkflowViews.render_instances_region_html([r1, r2], st)
    h_mine = WorkflowViews.render_instances_region_html([r1, r2], { ..st, active_filter: "mine" })
    h_q = WorkflowViews.render_instances_region_html([r1, r2], { ..st, query: "sla", query_lower: "sla" })
    h_empty = WorkflowViews.render_instances_region_html([r1, r2], { ..st, query: "zzz", query_lower: "zzz" })

    h_all.contains("2 shown")
        and h_all.contains("data-wf-instances-roc-ssr=\"true\"")
        and h_all.contains("data-open-workflow-task=\"task-1001\"")
        and h_mine.contains("1 shown")
        and h_mine.contains("data-instance-id=\"wf-1001\"")
        and !h_mine.contains("data-instance-id=\"wf-1002\"")
        and h_q.contains("1 shown")
        and h_q.contains("data-parent-instance-id=\"wf-bundle-9\"")
        and h_empty.contains("0 shown")
        and h_empty.contains("data-wf-instance-reset=\"true\"")
}

expect {
    t1 = {
        task_id: "tsk-1",
        instance_id: "wf-101",
        step_id: "approve_l1",
        def_title: "Dataset Access Approval",
        title: "Approve access to core.trades",
        kind: "approval",
        kind_label: "approval",
        status: "Open",
        status_lower: "open",
        status_pill: "pill-warning",
        is_escalated: False,
        escalation_tier: 0,
        escalation_label: "",
        due_at_unix: 1800000000,
        sla_urgency_class: "",
        sla_label: "2h remaining",
        assignee_label: "role: data_owner",
        scope_label: "Global",
        instance_href: "/workflows/wf-101?principal=alice",
        instance_version: 2,
        primary_cta_label: "Review / Act",
        can_claim: True,
        can_reassign: True,
        read_only: False,
        search_hay: "tsk-1 wf-101 approve access core.trades approval open",
    }
    t2 = {
        task_id: "tsk-2",
        instance_id: "wf-102",
        step_id: "ack_sla",
        def_title: "SLA Change Approval",
        title: "Acknowledge P99 latency shift",
        kind: "acknowledgement",
        kind_label: "acknowledgement",
        status: "Escalated",
        status_lower: "escalated",
        status_pill: "pill-danger",
        is_escalated: True,
        escalation_tier: 1,
        escalation_label: "Escalated · T1",
        due_at_unix: 1799990000,
        sla_urgency_class: " is-overdue",
        sla_label: "Overdue",
        assignee_label: "role: data_governor",
        scope_label: "Risk",
        instance_href: "/workflows/wf-102?principal=alice",
        instance_version: 3,
        primary_cta_label: "Review / Act",
        can_claim: False,
        can_reassign: True,
        read_only: False,
        search_hay: "tsk-2 wf-102 acknowledge p99 latency shift acknowledgement escalated",
    }
    ist = {
        section_id: "portico-wf-inbox-0",
        heading_id: "portico-persona-sec-0",
        title: "Action Queue",
        subtitle: "Pending approvals & acknowledgements",
        empty_message: "No pending tasks.",
        active_filter: "all",
        query: "",
        query_lower: "",
        show_timer_tick: True,
        read_only: False,
        fragment_base: "/api/workflows/fragments/inbox?principal=alice&section=0",
    }
    h_all = WorkflowViews.render_inbox_section_html([t1, t2], ist)
    h_esc = WorkflowViews.render_inbox_section_html([t1, t2], { ..ist, active_filter: "escalated" })
    h_empty = WorkflowViews.render_inbox_section_html([t1, t2], { ..ist, query: "zzz", query_lower: "zzz" })
    timers_h = WorkflowViews.render_detail_timers_html([
        {
            timer_id: "tm-1",
            kind: "escalation",
            tier: 1,
            state_label: "pending",
            state_pill: "pill-warning",
            is_pending: True,
            fire_at_unix: 1800000000,
            sla_urgency_class: "",
            sla_label: "1h left",
        },
    ])
    events_h = WorkflowViews.render_detail_events_html([
        {
            seq: 1,
            event_kind: "workflow_started",
            actor_id: "alice",
            step_id: "start",
            recorded_at_unix: 1799990000,
            payload_json: "{\"ok\":true}",
            tone_class: " is-active",
        },
    ])

    h_all.contains("2 tasks shown")
        and h_all.contains("data-wf-inbox-roc-ssr=\"true\"")
        and h_esc.contains("1 task shown")
        and h_esc.contains("data-task-id=\"tsk-2\"")
        and !h_esc.contains("data-task-id=\"tsk-1\"")
        and h_empty.contains("0 tasks shown")
        and h_empty.contains("data-inbox-reset=\"true\"")
        and timers_h.contains("data-due-unix=\"1800000000\"")
        and events_h.contains("data-event-seq=\"1\"")
}

expect {
    def_card = {
        def_id: "domain_sla_attestation",
        title: "Domain SLA Certification",
        version: 2,
        owner_slice: "governance",
        description: "Quarterly certification of domain SLAs",
        start_disabled: False,
        steps: [],
        start_form_fields: [
            {
                key: "domain",
                label: "Domain or Sub-Domain",
                adt_type: "TaxonomyScope",
                is_typed_adt: True,
                is_conditional: False,
                branch_label: "",
                required: True,
            },
            {
                key: "sla_target",
                label: "Proposed SLA",
                adt_type: "SlaTargetValue",
                is_typed_adt: True,
                is_conditional: True,
                branch_label: "SLA Branch",
                required: False,
            },
        ],
        typed_adt_count: 2,
    }
    grid_h = WorkflowViews.render_workflow_defs_grid_html([def_card])
    grid_h.contains("2 Typed ADTs")
        and grid_h.contains("data-wf-schema-inspector=\"domain_sla_attestation\"")
        and grid_h.contains("TaxonomyScope")
        and grid_h.contains("when: SLA Branch")
}
