# Pure Roc 0.1.0 SSR + Hypermedia Fragment Views: `OpsViews` (Core `portico-web`)
# Single source of truth for Ops & Telemetry Console tables (`/ops`):
# - Live Portlet Resilience Telemetry (`#ops-slot-health-body`)
# - Canary Widget Release Rings (`#ops-canary-body`)
# - OTLP Distributed Trace Spans (`#ops-otlp-body`)
# - Zero external dependencies; transpiled to Rust via `roc-forge build --emit=rs`

import web.Html
import web.Attr

OpsViews :: {}.{
    SlotHealthRow : {
        tile_id : Str,
        runtime : Str,
        state_upper : Str,
        state_pill_class : Str,
        code : Str,
        message : Str,
    }

    CanaryWidgetRow : {
        widget_id : Str,
        slice_id : Str,
        is_canary : Bool,
        canary_percent : U64,
        stable_version : Str,
        canary_version : Str,
        canary_errors : U64,
        auto_rollback_threshold : U64,
        rollback_count : U64,
    }

    OtlpSpanRow : {
        span_id : Str,
        operation : Str,
        status_label : Str,
        status_pill_class : Str,
        duration_ms : Str,
        tenant_id : Str,
        trace_id : Str,
        trace_short : Str,
        audit_trace_href : Str,
    }

    render_slot_health_tbody_html : List(SlotHealthRow) -> Str
    render_slot_health_tbody_html = |slots| {
        rows =
            if slots.len() == 0 {
                [
                    Html.tr(
                        [],
                        [
                            Html.td(
                                [Attr.colspan(5), Attr.class("text-muted")],
                                [Html.text("No portlet fault transitions reported yet — run a Fault Drill above or open the Dev Harness Drawer.")],
                            ),
                        ],
                    ),
                ]
            } else {
                slots
                |> List.map(|s|
                    Html.keyed(
                        "tr",
                        "slot-${s.tile_id}",
                        [],
                        [
                            Html.td([Attr.class("mono")], [Html.strong([], [Html.text(s.tile_id)])]),
                            Html.td([Attr.class("mono")], [Html.text(s.runtime)]),
                            Html.td([], [Html.span([Attr.class("pill ${s.state_pill_class} mono")], [Html.text(s.state_upper)])]),
                            Html.td([Attr.class("mono")], [Html.text(if s.code == "" { "—" } else { s.code })]),
                            Html.td([Attr.class("text-muted")], [Html.text(if s.message == "" { "Recovered healthy" } else { s.message })]),
                        ],
                    )
                )
            }
        Html.to_html(Html.tbody([Attr.id("ops-slot-health-body"), Attr.data("ops-slot-roc-ssr", "true")], rows))
    }

    render_canary_tbody_html : List(CanaryWidgetRow) -> Str
    render_canary_tbody_html = |widgets| {
        rows =
            if widgets.len() == 0 {
                [
                    Html.tr(
                        [],
                        [Html.td([Attr.colspan(6), Attr.class("text-muted")], [Html.text("No canary widgets registered.")])],
                    ),
                ]
            } else {
                widgets
                |> List.map(|w| {
                    ring_pill =
                        if w.is_canary {
                            Html.span([Attr.class("pill pill-warning mono")], [Html.text("CANARY ${w.canary_percent.to_str()}%")])
                        } else {
                            Html.span([Attr.class("pill pill-success mono")], [Html.text("STABLE")])
                        }
                    next_ring = if w.is_canary { "stable" } else { "canary" }
                    btn_label = if w.is_canary { "Rollback Stable" } else { "Promote Canary" }
                    Html.keyed(
                        "tr",
                        "canary-${w.widget_id}",
                        [],
                        [
                            Html.td(
                                [Attr.class("mono")],
                                [
                                    Html.strong([], [Html.text(w.widget_id)]),
                                    Html.div([Attr.class("text-muted"), Attr.style("font-size", "10px")], [Html.text(w.slice_id)]),
                                ],
                            ),
                            Html.td([], [ring_pill]),
                            Html.td([Attr.class("mono")], [Html.text("${w.stable_version} / ${w.canary_version}")]),
                            Html.td([Attr.class("mono")], [Html.text("${w.canary_errors.to_str()} / ${w.auto_rollback_threshold.to_str()}")]),
                            Html.td([Attr.class("mono")], [Html.text(w.rollback_count.to_str())]),
                            Html.td(
                                [],
                                [
                                    Html.button(
                                        [
                                            Attr.type_("button"),
                                            Attr.class("btn btn-sm"),
                                            Attr.data("canary-widget", w.widget_id),
                                            Attr.data("canary-ring", next_ring),
                                        ],
                                        [Html.text(btn_label)],
                                    ),
                                ],
                            ),
                        ],
                    )
                })
            }
        Html.to_html(Html.tbody([Attr.id("ops-canary-body"), Attr.data("ops-canary-roc-ssr", "true")], rows))
    }

    render_otlp_tbody_html : List(OtlpSpanRow) -> Str
    render_otlp_tbody_html = |spans| {
        rows =
            if spans.len() == 0 {
                [
                    Html.tr(
                        [],
                        [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("No OTLP spans recorded yet.")])],
                    ),
                ]
            } else {
                spans
                |> List.map(|sp| {
                    trace_cell =
                        if sp.trace_id == "" {
                            Html.span([Attr.class("text-muted")], [Html.text("—")])
                        } else {
                            Html.a(
                                [
                                    Attr.class("pill mono"),
                                    Attr.style("text-decoration", "none"),
                                    Attr.style("font-size", "10px"),
                                    Attr.href(sp.audit_trace_href),
                                ],
                                [Html.text("${sp.trace_short}…")],
                            )
                        }
                    Html.keyed(
                        "tr",
                        "span-${sp.span_id}",
                        [],
                        [
                            Html.td([Attr.class("mono")], [Html.text(sp.operation)]),
                            Html.td([], [Html.span([Attr.class("pill ${sp.status_pill_class} mono")], [Html.text(sp.status_label)])]),
                            Html.td([Attr.class("mono")], [Html.text("${sp.duration_ms} ms")]),
                            Html.td([Attr.class("mono")], [Html.text(sp.tenant_id)]),
                            Html.td([Attr.class("mono")], [trace_cell]),
                        ],
                    )
                })
            }
        Html.to_html(Html.tbody([Attr.id("ops-otlp-body"), Attr.data("ops-otlp-roc-ssr", "true")], rows))
    }

    # -------------------------------------------------------------------------
    # Ops RUM Widget Metrics, JWKS Key Ring, Backends & Workflow Bottlenecks
    # -------------------------------------------------------------------------

    RumWidgetRow : {
        widget_id : Str,
        mounts : U64,
        avg_mount_ms : Str,
        bar_pct : U64,
        bar_class : Str,
        p95_mount_ms : Str,
        max_mount_ms : Str,
        impressions : U64,
        removals : U64,
        errors : U64,
        long_tasks : U64,
    }

    JwksKeyRow : {
        kid : Str,
        key_type : Str,
        alg : Str,
        active : Bool,
        public_x : Str,
    }

    BackendPillRow : {
        store : Str,
        driver : Str,
        healthy : Bool,
    }

    RoleLoadRow : {
        role : Str,
        open_count : U64,
        escalated_count : U64,
        bar_pct : U64,
    }

    BottleneckStepRow : {
        step_id : Str,
        def_id : Str,
        active_count : U64,
        escalated_count : U64,
        bar_pct : U64,
    }

    render_rum_tbody_html : List(RumWidgetRow) -> Str
    render_rum_tbody_html = |widgets| {
        rows =
            if widgets.len() == 0 {
                [Html.tr([], [Html.td([Attr.colspan(9), Attr.class("text-muted")], [Html.text("Waiting for client RUM beacons from mounted widgets…")])])]
            } else {
                widgets
                |> List.map(|w| {
                    err_cell =
                        if w.errors > 0 {
                            Html.span([Attr.class("pill pill-danger")], [Html.text(w.errors.to_str())])
                        } else {
                            Html.text("0")
                        }
                    Html.keyed(
                        "tr",
                        "rum-${w.widget_id}",
                        [],
                        [
                            Html.td([Attr.class("mono")], [Html.strong([], [Html.text(w.widget_id)])]),
                            Html.td([Attr.class("mono")], [Html.text(w.mounts.to_str())]),
                            Html.td(
                                [Attr.class("mono")],
                                [
                                    Html.span(
                                        [Attr.class("portico-bar-cell")],
                                        [
                                            Html.span(
                                                [Attr.class("portico-bar-track")],
                                                [Html.span([Attr.class("portico-bar-fill ${w.bar_class}"), Attr.style("width", "${w.bar_pct.to_str()}%")], [])],
                                            ),
                                            Html.span([], [Html.text(w.avg_mount_ms)]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.td([Attr.class("mono")], [Html.text(w.p95_mount_ms)]),
                            Html.td([Attr.class("mono")], [Html.text(w.max_mount_ms)]),
                            Html.td([Attr.class("mono")], [Html.text(w.impressions.to_str())]),
                            Html.td([Attr.class("mono")], [Html.text(w.removals.to_str())]),
                            Html.td([Attr.class("mono")], [err_cell]),
                            Html.td([Attr.class("mono")], [Html.text(w.long_tasks.to_str())]),
                        ],
                    )
                })
            }
        Html.to_html(Html.tbody([Attr.id("ops-rum-body"), Attr.data("ops-rum-roc-ssr", "true")], rows))
    }

    render_jwks_tbody_html : List(JwksKeyRow) -> Str
    render_jwks_tbody_html = |keys| {
        rows =
            if keys.len() == 0 {
                [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("No JWKS signing keys loaded.")])])]
            } else {
                keys
                |> List.map(|k| {
                    status_pill =
                        if k.active {
                            Html.span([Attr.class("pill pill-success mono")], [Html.text("ACTIVE SIGNING")])
                        } else {
                            Html.span([Attr.class("pill mono")], [Html.text("VERIFY-ONLY")])
                        }
                    pub_node =
                        if k.public_x == "" {
                            Html.span([Attr.class("text-muted")], [Html.text("(symmetric secret hidden)")])
                        } else {
                            Html.code([], [Html.text(k.public_x)])
                        }
                    Html.keyed(
                        "tr",
                        "jwk-${k.kid}",
                        [],
                        [
                            Html.td([Attr.class("mono")], [Html.strong([], [Html.text(k.kid)])]),
                            Html.td([Attr.class("mono")], [Html.text(k.key_type)]),
                            Html.td([Attr.class("mono")], [Html.text(k.alg)]),
                            Html.td([], [status_pill]),
                            Html.td([Attr.class("mono"), Attr.style("font-size", "11px")], [pub_node]),
                        ],
                    )
                })
            }
        Html.to_html(Html.tbody([Attr.id("ops-jwks-body"), Attr.data("ops-jwks-roc-ssr", "true")], rows))
    }

    render_backends_html : List(BackendPillRow) -> Str
    render_backends_html = |backends| {
        pills =
            backends
            |> List.map(|b|
                Html.span(
                    [
                        Attr.class(if b.healthy { "pill pill-success mono" } else { "pill pill-warning mono" }),
                        Attr.style("font-size", "10px"),
                    ],
                    [Html.text("${b.store}:${b.driver}")],
                )
            )
        Html.to_html(
            Html.div(
                [
                    Attr.id("ops-backends-pills"),
                    Attr.class("w-inline"),
                    Attr.style("flex-wrap", "wrap"),
                    Attr.style("gap", "6px"),
                    Attr.data("ops-backends-roc-ssr", "true"),
                ],
                pills,
            ),
        )
    }

    render_role_load_tbody_html : List(RoleLoadRow) -> Str
    render_role_load_tbody_html = |roles| {
        rows =
            if roles.len() == 0 {
                [Html.tr([], [Html.td([Attr.colspan(4), Attr.class("text-muted")], [Html.text("No open role tasks in queue.")])])]
            } else {
                roles
                |> List.map(|r| {
                    esc_cell =
                        if r.escalated_count > 0 {
                            Html.span([Attr.class("pill pill-danger mono")], [Html.text(r.escalated_count.to_str())])
                        } else {
                            Html.span([Attr.class("mono text-muted")], [Html.text("0")])
                        }
                    bar_cls = if r.escalated_count > 0 { "portico-ops-wf-bar-fill is-escalated" } else { "portico-ops-wf-bar-fill" }
                    Html.keyed(
                        "tr",
                        "rload-${r.role}",
                        [],
                        [
                            Html.td([Attr.class("mono")], [Html.strong([], [Html.text(r.role)])]),
                            Html.td([Attr.class("mono")], [Html.text(r.open_count.to_str())]),
                            Html.td([], [esc_cell]),
                            Html.td(
                                [],
                                [
                                    Html.div(
                                        [Attr.class("portico-ops-wf-bar"), Attr.aria_label("${r.open_count.to_str()} open tasks")],
                                        [Html.span([Attr.class("portico-ops-wf-bar-track")], [Html.span([Attr.class(bar_cls), Attr.style("width", "${r.bar_pct.to_str()}%")], [])])],
                                    ),
                                ],
                            ),
                        ],
                    )
                })
            }
        Html.to_html(Html.tbody([Attr.id("ops-wf-role-load"), Attr.data("ops-wf-role-roc-ssr", "true")], rows))
    }

    render_bottlenecks_tbody_html : List(BottleneckStepRow) -> Str
    render_bottlenecks_tbody_html = |steps| {
        rows =
            if steps.len() == 0 {
                [Html.tr([], [Html.td([Attr.colspan(4), Attr.class("text-muted")], [Html.text("No active bottleneck steps detected.")])])]
            } else {
                steps
                |> List.map(|s| {
                    esc_cell =
                        if s.escalated_count > 0 {
                            Html.span([Attr.class("pill pill-danger mono")], [Html.text(s.escalated_count.to_str())])
                        } else {
                            Html.span([Attr.class("mono text-muted")], [Html.text("0")])
                        }
                    bar_cls = if s.escalated_count > 0 { "portico-ops-wf-bar-fill is-escalated" } else { "portico-ops-wf-bar-fill" }
                    Html.keyed(
                        "tr",
                        "bneck-${s.def_id}-${s.step_id}",
                        [],
                        [
                            Html.td(
                                [Attr.class("mono")],
                                [
                                    Html.strong([], [Html.text(s.step_id)]),
                                    Html.div([Attr.class("text-muted"), Attr.style("font-size", "10px")], [Html.text(s.def_id)]),
                                ],
                            ),
                            Html.td([Attr.class("mono")], [Html.text(s.active_count.to_str())]),
                            Html.td([], [esc_cell]),
                            Html.td(
                                [],
                                [
                                    Html.div(
                                        [Attr.class("portico-ops-wf-bar"), Attr.aria_label("${s.active_count.to_str()} active instances at step")],
                                        [Html.span([Attr.class("portico-ops-wf-bar-track")], [Html.span([Attr.class(bar_cls), Attr.style("width", "${s.bar_pct.to_str()}%")], [])])],
                                    ),
                                ],
                            ),
                        ],
                    )
                })
            }
        Html.to_html(Html.tbody([Attr.id("ops-wf-bottlenecks"), Attr.data("ops-wf-bottleneck-roc-ssr", "true")], rows))
    }
    OpsConsoleModel : {
        principal_slug : Str,
        home_path : Str,
    }

    render_ops_disclosure : Str, Str, Str, Str, List(Html.VNode({})) -> Html.VNode({})
    render_ops_disclosure = |details_id, title_txt, subtitle_txt, badge_txt, body_children|
        Html.node(
            "details",
            [Attr.id(details_id), Attr.class("portico-card portico-disclosure")],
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
                        Html.span(
                            [Attr.class("portico-disclosure-meta")],
                            [Html.span([Attr.class("pill mono")], [Html.text(badge_txt)])],
                        ),
                    ],
                ),
                Html.div([Attr.class("portico-disclosure-body w-stack")], body_children),
            ],
        )

    render_ops_feature_flags_section : Str -> Html.VNode({})
    render_ops_feature_flags_section = |principal_slug| {
        create_ff_schema_json = "{\"id\":\"ops_create_feature_flag_v1\",\"title\":\"Register Feature Flag\",\"description\":\"Create a new feature flag to control feature, UI, or API visibility (Governor only).\",\"fields\":[{\"key\":\"key\",\"label\":\"Flag Key (e.g. ui.experimental_panel or api.export_csv)\",\"kind\":\"text\",\"required\":true,\"min_len\":4,\"max_len\":80},{\"key\":\"label\",\"label\":\"Display Label\",\"kind\":\"text\",\"required\":true,\"min_len\":2,\"max_len\":100},{\"key\":\"scope\",\"label\":\"Visibility Scope\",\"kind\":\"single_select\",\"required\":true,\"options\":[{\"value\":\"ui_surface\",\"label\":\"UI Surface\"},{\"value\":\"slice_route\",\"label\":\"Feature Route\"},{\"value\":\"api_capability\",\"label\":\"API / MCP Capability\"}]},{\"key\":\"slice_id\",\"label\":\"Target Capability\",\"kind\":\"slice_ref\",\"required\":false,\"visible_when\":{\"field\":\"scope\",\"equals\":\"slice_route\",\"branch_label\":\"Feature Route Scope\"}},{\"key\":\"default_state\",\"label\":\"Default State\",\"kind\":\"single_select\",\"required\":true,\"options\":[{\"value\":\"off\",\"label\":\"Disabled (off)\"},{\"value\":\"on\",\"label\":\"Enabled (on)\"},{\"value\":\"rollout:25%\",\"label\":\"Rollout 25%\"},{\"value\":\"rollout:50%\",\"label\":\"Rollout 50%\"}]},{\"key\":\"description\",\"label\":\"Description\",\"kind\":\"text\",\"required\":false,\"min_len\":0,\"max_len\":240}]}"
        create_ff_initial_json = "{\"scope\":\"ui_surface\",\"default_state\":\"off\"}"
        override_disclosure = render_ops_disclosure(
            "ops-ff-override-disclosure",
            "Targeting Override Editor",
            "Add or clear Tenant, Role, or Principal overrides (Kill Switch → Env → Principal → Role → Tenant → Default)",
            "Layered Precedence",
            [
                Html.form(
                    [Attr.id("ops-ff-override-form"), Attr.class("w-stack"), Attr.style("gap", "8px")],
                    [
                        Html.div(
                            [Attr.class("portico-ff-controls-grid")],
                            [
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Feature Flag")]),
                                        Html.select([Attr.id("ops-ff-ov-key"), Attr.class("portico-wf-control"), Attr.attr("required", "true")], []),
                                    ],
                                ),
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Target Layer")]),
                                        Html.select(
                                            [Attr.id("ops-ff-ov-layer"), Attr.class("portico-wf-control")],
                                            [
                                                Html.option([Attr.value("tenant")], [Html.text("Tenant Override")]),
                                                Html.option([Attr.value("role")], [Html.text("Role Override")]),
                                                Html.option([Attr.value("principal")], [Html.text("Principal Override")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Target ID (e.g. sandbox, data_consumer, operator)")]),
                                        Html.input([Attr.id("ops-ff-ov-target"), Attr.type_("text"), Attr.class("portico-wf-control mono"), Attr.placeholder("sandbox"), Attr.attr("required", "true")], []),
                                    ],
                                ),
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Override State (on, off, or rollout:50%)")]),
                                        Html.input([Attr.id("ops-ff-ov-state"), Attr.type_("text"), Attr.class("portico-wf-control mono"), Attr.value("off"), Attr.placeholder("on | off | rollout:25%"), Attr.attr("required", "true")], []),
                                    ],
                                ),
                            ],
                        ),
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap")],
                            [
                                Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Save Targeting Override")]),
                                Html.button([Attr.type_("button"), Attr.id("ops-ff-ov-clear-btn"), Attr.class("btn btn-sm")], [Html.text("Clear All Overrides on Flag")]),
                            ],
                        ),
                    ],
                ),
            ],
        )

        eval_disclosure = render_ops_disclosure(
            "ops-ff-eval-disclosure",
            "Live Evaluation Simulator",
            "Preview exact flag outcome, winning precedence layer, and deterministic rollout bucket for any principal + tenant",
            "FNV-1a Bucket",
            [
                Html.form(
                    [Attr.id("ops-ff-eval-form"), Attr.class("w-stack"), Attr.style("gap", "8px")],
                    [
                        Html.div(
                            [Attr.class("portico-ff-controls-grid")],
                            [
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Feature Flag")]),
                                        Html.select([Attr.id("ops-ff-eval-key"), Attr.class("portico-wf-control"), Attr.attr("required", "true")], []),
                                    ],
                                ),
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Principal Slug")]),
                                        Html.input([Attr.id("ops-ff-eval-principal"), Attr.type_("text"), Attr.class("portico-wf-control mono"), Attr.value(""), Attr.placeholder("current principal")], []),
                                    ],
                                ),
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Tenant ID")]),
                                        Html.input([Attr.id("ops-ff-eval-tenant"), Attr.type_("text"), Attr.class("portico-wf-control mono"), Attr.value("production"), Attr.placeholder("production")], []),
                                    ],
                                ),
                                Html.label(
                                    [Attr.class("w-stack"), Attr.style("gap", "3px"), Attr.style("font-size", "11.5px")],
                                    [
                                        Html.span([], [Html.text("Explicit Roles (optional, comma-separated)")]),
                                        Html.input([Attr.id("ops-ff-eval-roles"), Attr.type_("text"), Attr.class("portico-wf-control mono"), Attr.placeholder("leave blank for principal's roles")], []),
                                    ],
                                ),
                            ],
                        ),
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap"), Attr.style("align-items", "center")],
                            [
                                Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Evaluate Flag")]),
                                Html.div([Attr.id("ops-ff-eval-result"), Attr.class("mono"), Attr.style("font-size", "12px")], []),
                            ],
                        ),
                    ],
                ),
            ],
        )

        create_disclosure = render_ops_disclosure(
            "ops-ff-create-disclosure",
            "Create New Feature Flag",
            "Register a new feature flag to control feature, UI, or API visibility",
            "Governor Only",
            [
                Html.node(
                    "portico-workflow-form",
                    [
                        Attr.id("ops-ff-create-typed-form"),
                        Attr.data("ops-ff-create-typed-form", "true"),
                        Attr.attr("mode", "endpoint"),
                        Attr.attr("submit-url", "/api/ops/feature-flags"),
                        Attr.attr("success-event", "portico.event.v1.ops_feature_flag_created"),
                        Attr.attr("submit-label", "Create Feature Flag"),
                        Attr.attr("principal", principal_slug),
                        Attr.attr("schema-json", create_ff_schema_json),
                        Attr.attr("initial-values-json", create_ff_initial_json),
                    ],
                    [],
                ),
            ],
        )

        Html.section(
            [
                Attr.id("ops-feature-flags-card"),
                Attr.class("w-card w-stack"),
                Attr.style("padding", "14px"),
                Attr.style("gap", "10px"),
                Attr.data("ops-section", "feature-flags"),
                Attr.data("ops-panel", "feature-flags"),
                Attr.attr("aria-labelledby", "ops-ff-heading"),
            ],
            [
                Html.div(
                    [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px"), Attr.style("align-items", "center")],
                    [
                        Html.div(
                            [],
                            [
                                Html.h3([Attr.id("ops-ff-heading"), Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Feature Flags & Visibility Controls")]),
                                Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12px")], [Html.text("Live layered targeting across routes, in-page UI surfaces, and capabilities"), Html.span([Attr.class("portico-ui-debug")], [Html.text(" (Valkey + PostgreSQL persisted, policy-audited, SSE-synced)")]), Html.text(".")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                            [
                                Html.span([Attr.id("ops-ff-summary-pill"), Attr.class("pill pill-primary mono")], [Html.text("loading flags…")]),
                                Html.button([Attr.type_("button"), Attr.id("ops-ff-refresh-btn"), Attr.class("btn btn-sm")], [Html.text("Reload Flags")]),
                            ],
                        ),
                    ],
                ),
                Html.div([Attr.id("ops-ff-status-banner"), Attr.class("portico-card"), Attr.style("padding", "8px 10px"), Attr.style("font-size", "12px"), Attr.hidden(True)], []),
                Html.div(
                    [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px"), Attr.style("align-items", "center")],
                    [
                        Html.input([Attr.id("ops-ff-search"), Attr.type_("search"), Attr.class("portico-wf-control"), Attr.style("max-width", "260px"), Attr.placeholder("Filter flags by key or label…"), Attr.aria_label("Filter feature flags")], []),
                        Html.select(
                            [Attr.id("ops-ff-scope-filter"), Attr.class("portico-wf-control"), Attr.style("max-width", "190px"), Attr.aria_label("Filter by feature flag scope")],
                            [
                                Html.option([Attr.value("all")], [Html.text("All Scopes")]),
                                Html.option([Attr.value("slice_route")], [Html.text("Feature Routes")]),
                                Html.option([Attr.value("ui_surface")], [Html.text("UI Surfaces")]),
                                Html.option([Attr.value("api_capability")], [Html.text("APIs & MCP Tools")]),
                            ],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.class("portico-table-wrap"), Attr.tabindex(0), Attr.role("region"), Attr.attr("aria-labelledby", "ops-ff-heading")],
                    [
                        Html.table(
                            [Attr.id("ops-ff-table"), Attr.class("portico-table portico-table-compact"), Attr.aria_label("Portal Feature Flags")],
                            [
                                Html.thead(
                                    [],
                                    [
                                        Html.tr(
                                            [],
                                            [
                                                Html.th([Attr.attr("scope", "col")], [Html.text("Flag")]),
                                                Html.th([Attr.attr("scope", "col")], [Html.text("Scope")]),
                                                Html.th([Attr.attr("scope", "col")], [Html.text("Default / Rollout")]),
                                                Html.th([Attr.attr("scope", "col")], [Html.text("Kill Switch")]),
                                                Html.th([Attr.attr("scope", "col")], [Html.text("Overrides")]),
                                                Html.th([Attr.attr("scope", "col")], [Html.text("Your Session")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.tbody(
                                    [Attr.id("ops-ff-tbody")],
                                    [Html.tr([], [Html.td([Attr.colspan(6), Attr.class("text-muted")], [Html.text("Loading feature flags…")])])],
                                ),
                            ],
                        ),
                    ],
                ),
                override_disclosure,
                eval_disclosure,
                create_disclosure,
            ],
        )
    }

    ops_tab_btn : Str, Str, Bool -> Html.VNode({})
    ops_tab_btn = |tab_id, label, is_active|
        Html.button(
            [
                Attr.type_("button"),
                Attr.role("tab"),
                Attr.class(if is_active { "portico-ws-tab is-active" } else { "portico-ws-tab" }),
                Attr.attr("aria-selected", if is_active { "true" } else { "false" }),
                Attr.data("ops-tab", tab_id),
            ],
            [Html.text(label)],
        )

    ops_kpi_cell : Str, Str, Str -> Html.VNode({})
    ops_kpi_cell = |val_id, init_val, lbl|
        Html.div(
            [Attr.class("portico-kpi-cell")],
            [
                Html.span([Attr.id(val_id), Attr.class("portico-kpi-val mono")], [Html.text(init_val)]),
                Html.span([Attr.class("portico-kpi-lbl")], [Html.text(lbl)]),
            ],
        )

    render_ops_console_html : OpsConsoleModel -> Str
    render_ops_console_html = |m| {
        p = m.principal_slug
        home = m.home_path

        Html.to_html(
            Html.section(
                [
                    Attr.id("portico-ops-console"),
                    Attr.class("portico-card w-stack"),
                    Attr.data("principal", p),
                    Attr.data("ops-console-roc-ssr", "true"),
                ],
                [
                    Html.header(
                        [
                            Attr.class("portico-catalog-header-bar portico-page-header-bar"),
                            Attr.aria_label("Live Ops Telemetry Overview"),
                            Attr.title("Live operational telemetry across all platform capabilities, plus zero-downtime signing key rotation."),
                        ],
                        [
                            Html.div(
                                [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                                [
                                    Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text("Live Ops Telemetry & OIDC JWKS Key Ring")]),
                                    Html.div(
                                        [Attr.class("portico-catalog-stats portico-page-stats")],
                                        [
                                            Html.span([Attr.id("ops-audit-chain-pill"), Attr.class("pill pill-success mono"), Attr.title("SHA-256 Audit Ledger hash chain")], [Html.text("SHA-256 CHAIN VERIFIED")]),
                                            Html.span([Attr.id("ops-status-pill"), Attr.class("pill pill-success mono")], [Html.text("LIVE SCRAPE · 3s")]),
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                                [
                                    Html.button([Attr.type_("button"), Attr.id("ops-refresh-btn"), Attr.class("btn btn-sm btn-primary")], [Html.text("Refresh Now")]),
                                    Html.a([Attr.class("btn btn-sm"), Attr.href("/metrics"), Attr.attr("target", "_blank"), Attr.attr("rel", "noopener")], [Html.text("Portal /metrics")]),
                                    Html.a([Attr.class("btn btn-sm"), Attr.href("/.well-known/jwks.json"), Attr.attr("target", "_blank"), Attr.attr("rel", "noopener")], [Html.text("/.well-known/jwks.json")]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.id("ops-subtabs"), Attr.class("portico-ws-top-row"), Attr.role("tablist"), Attr.aria_label("Ops Console Sections")],
                        [
                            Html.div(
                                [Attr.class("portico-ws-tabs")],
                                [
                                    ops_tab_btn("overview", "Overview", True),
                                    ops_tab_btn("feature-flags", "Feature Flags", False),
                                    ops_tab_btn("governance", "Governance", False),
                                    ops_tab_btn("workflows", "Workflow SLA", False),
                                    ops_tab_btn("rum", "Widget RUM", False),
                                    ops_tab_btn("jwks", "JWKS & Sessions", False),
                                    ops_tab_btn("resilience", "Slot Resilience", False),
                                    ops_tab_btn("canary", "Canary & OTLP", False),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("portico-kpi-strip portico-kpi-strip-ops")],
                        [
                            Html.div(
                                [Attr.class("portico-kpi-cell-stack")],
                                [
                                    Html.div([Attr.class("portico-kpi-lbl")], [Html.text("Portal HTTP / Proxy")]),
                                    Html.div([Attr.id("ops-kpi-http"), Attr.class("portico-kpi-val mono")], [Html.text("—")]),
                                    Html.svg([Attr.id("ops-spark-http"), Attr.attr("viewBox", "0 0 180 28"), Attr.width("100%"), Attr.height("28"), Attr.style("margin-top", "4px"), Attr.style("display", "block")], []),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-kpi-cell-stack")],
                                [
                                    Html.div([Attr.class("portico-kpi-lbl")], [Html.text("Policy Allow / Deny / Rev")]),
                                    Html.div([Attr.id("ops-kpi-cedar"), Attr.class("portico-kpi-val mono")], [Html.text("—")]),
                                    Html.div([Attr.id("ops-kpi-policies"), Attr.class("text-muted mono"), Attr.style("font-size", "11px"), Attr.style("margin-top", "4px")], [Html.text("—")]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-kpi-cell-stack")],
                                [
                                    Html.div([Attr.class("portico-kpi-lbl")], [Html.text("Data-Plane Queries")]),
                                    Html.div([Attr.id("ops-kpi-parquet"), Attr.class("portico-kpi-val mono")], [Html.text("—")]),
                                    Html.svg([Attr.id("ops-spark-parquet"), Attr.attr("viewBox", "0 0 180 28"), Attr.width("100%"), Attr.height("28"), Attr.style("margin-top", "4px"), Attr.style("display", "block")], []),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-kpi-cell-stack"), Attr.title("Cumulative binary Apache Arrow IPC payload and frame count streamed over WebSocket (0x00 Schema, 0x01 Initial/Add, 0x02 Upsert, 0x04 Page)")],
                                [
                                    Html.div([Attr.class("portico-kpi-lbl")], [Html.text("Arrow IPC Throughput")]),
                                    Html.div([Attr.id("ops-kpi-arrow"), Attr.class("portico-kpi-val mono"), Attr.title("Cumulative binary Apache Arrow IPC bytes and WebSocket frames sent")], [Html.text("—")]),
                                    Html.div([Attr.id("ops-kpi-ws"), Attr.class("text-muted mono"), Attr.style("font-size", "11px"), Attr.style("margin-top", "4px")], [Html.text("Active WS: —")]),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-kpi-cell-stack")],
                                [
                                    Html.div([Attr.class("portico-kpi-lbl")], [Html.text("Outbox Relay & Stores")]),
                                    Html.div([Attr.id("ops-kpi-outbox"), Attr.class("portico-kpi-val mono")], [Html.text("—")]),
                                    Html.div([Attr.id("ops-backends-pills"), Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "4px"), Attr.style("margin-top", "4px")], []),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.id("ops-layout-grid"), Attr.class("portico-ops-split")],
                        [
                            Html.div(
                                [Attr.class("portico-ops-primary w-stack")],
                                [
                                    render_ops_feature_flags_section(p),
                                    Html.section(
                                        [
                                            Attr.id("ops-governance-card"),
                                            Attr.class("w-card w-stack"),
                                            Attr.style("padding", "14px"),
                                            Attr.data("ops-governance-card", "true"),
                                            Attr.data("ops-section", "governance"),
                                            Attr.data("ops-panel", "governance"),
                                            Attr.attr("aria-labelledby", "ops-gov-heading"),
                                        ],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.id("ops-gov-heading"), Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Contract Compliance & Marketplace Adoption")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Live data contract compliance, access policy alignment, quality scores, and marketplace adoption.")]),
                                                        ],
                                                    ),
                                                    Html.div([Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")], [Html.span([Attr.id("ops-gov-summary-pill"), Attr.class("pill pill-primary mono")], [Html.text("contracts: — · drift: —")])]),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-ops-wf-metrics")],
                                                [
                                                    ops_kpi_cell("ops-gov-contracts", "—", "Active Contracts"),
                                                    ops_kpi_cell("ops-gov-drift", "—", "Critical Policy Drift"),
                                                    ops_kpi_cell("ops-gov-dq", "—", "Average DQ Score"),
                                                    ops_kpi_cell("ops-gov-products", "—", "Data Products"),
                                                    ops_kpi_cell("ops-gov-subs", "—", "Marketplace Subscriptions"),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-table-wrap"), Attr.tabindex(0), Attr.role("region"), Attr.attr("aria-labelledby", "ops-gov-heading")],
                                                [
                                                    Html.table(
                                                        [Attr.class("portico-table portico-table-compact"), Attr.aria_label("Contract Compliance Breakdown")],
                                                        [
                                                            Html.thead(
                                                                [],
                                                                [
                                                                    Html.tr(
                                                                        [],
                                                                        [
                                                                            Html.th([Attr.attr("scope", "col")], [Html.text("Contract / Asset")]),
                                                                            Html.th([Attr.attr("scope", "col")], [Html.text("Version")]),
                                                                            Html.th([Attr.attr("scope", "col")], [Html.text("DQ Score")]),
                                                                            Html.th([Attr.attr("scope", "col")], [Html.text("CDEs")]),
                                                                            Html.th([Attr.attr("scope", "col")], [Html.text("Policy Alignment")]),
                                                                        ],
                                                                    ),
                                                                ],
                                                            ),
                                                            Html.tbody([Attr.id("ops-gov-contracts-body")], [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("Waiting for governance telemetry…")])])]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.section(
                                        [
                                            Attr.id("ops-workflow-sla-card"),
                                            Attr.class("w-card w-stack"),
                                            Attr.style("padding", "14px"),
                                            Attr.data("ops-section", "workflow-sla"),
                                            Attr.data("ops-panel", "workflows"),
                                            Attr.attr("aria-labelledby", "ops-wf-sla-heading"),
                                        ],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.id("ops-wf-sla-heading"), Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Workflow Engine SLA & Bottleneck Telemetry")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Live SLA attainment, active workflow queue pressure, role task load, and bottleneck step distribution.")]),
                                                        ],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                                        [
                                                            Html.span([Attr.id("ops-wf-summary-pill"), Attr.class("pill pill-primary mono")], [Html.text("defs: — · total: —")]),
                                                            Html.button([Attr.type_("button"), Attr.id("btn-ops-replay-projections"), Attr.class("btn btn-sm"), Attr.data("ops-replay-projections", "true"), Attr.title("Rebuild SLA certification and catalog change history views from completed workflow instances")], [Html.text("Rebuild Projections")]),
                                                            Html.a([Attr.class("btn btn-sm"), Attr.href("/workflows?principal=${p}")], [Html.text("Workflows Console")]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                            Html.div([Attr.id("ops-replay-banner"), Attr.hidden(True), Attr.class("w-inline"), Attr.style("padding", "8px 10px"), Attr.style("background", "rgba(22,163,74,0.08)"), Attr.style("border", "1px solid rgba(22,163,74,0.3)"), Attr.style("border-radius", "6px"), Attr.style("font-size", "12px"), Attr.attr("aria-live", "polite")], []),
                                            Html.div(
                                                [Attr.class("portico-ops-wf-metrics")],
                                                [
                                                    ops_kpi_cell("ops-wf-sla-pct", "-", "SLA Attainment (%)"),
                                                    ops_kpi_cell("ops-wf-active", "-", "Active / Waiting Instances"),
                                                    ops_kpi_cell("ops-wf-escalated", "-", "Open / Escalated Tasks"),
                                                    ops_kpi_cell("ops-wf-timers", "-", "Pending Timers"),
                                                    ops_kpi_cell("ops-wf-cycle", "-", "Avg Cycle Time"),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-ops-wf-grid")],
                                                [
                                                    Html.div(
                                                        [Attr.class("w-stack"), Attr.style("gap", "6px"), Attr.style("min-width", "0")],
                                                        [
                                                            Html.h4([Attr.class("portico-ops-wf-subhead")], [Html.text("Open Task Load by Role")]),
                                                            Html.div(
                                                                [Attr.class("portico-table-wrap")],
                                                                [
                                                                    Html.table(
                                                                        [Attr.class("portico-table portico-table-compact"), Attr.aria_label("Open Task Load by Role")],
                                                                        [
                                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Role")]), Html.th([], [Html.text("Open")]), Html.th([], [Html.text("Escalated")]), Html.th([], [Html.text("Load")])])]),
                                                                            Html.tbody([Attr.id("ops-wf-role-load")], [Html.tr([], [Html.td([Attr.colspan(4), Attr.class("text-muted")], [Html.text("Loading role task distribution…")])])]),
                                                                        ],
                                                                    ),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-stack"), Attr.style("gap", "6px"), Attr.style("min-width", "0")],
                                                        [
                                                            Html.h4([Attr.class("portico-ops-wf-subhead")], [Html.text("Active Bottleneck Steps")]),
                                                            Html.div(
                                                                [Attr.class("portico-table-wrap")],
                                                                [
                                                                    Html.table(
                                                                        [Attr.class("portico-table portico-table-compact"), Attr.aria_label("Active Bottleneck Steps")],
                                                                        [
                                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Workflow / Step")]), Html.th([], [Html.text("Active")]), Html.th([], [Html.text("Escalated")]), Html.th([], [Html.text("Queue")])])]),
                                                                            Html.tbody([Attr.id("ops-wf-bottlenecks")], [Html.tr([], [Html.td([Attr.colspan(4), Attr.class("text-muted")], [Html.text("Loading active bottleneck steps…")])])]),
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
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "14px"), Attr.data("ops-panel", "rum")],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Widget Performance Telemetry")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Client-side mount times, impressions, and error counts with automatic PII query redaction.")]),
                                                        ],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                                        [
                                                            Html.span([Attr.id("ops-rum-summary"), Attr.class("pill pill-primary mono")], [Html.text("events: 0 · widgets: 0")]),
                                                            Html.span([Attr.class("pill pill-success mono")], [Html.text("EDGE PII SCRUBBED")]),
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
                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Widget / Slot")]), Html.th([], [Html.text("Mounts")]), Html.th([], [Html.text("Avg Mount (ms)")]), Html.th([], [Html.text("p95 (ms)")]), Html.th([], [Html.text("Max (ms)")]), Html.th([], [Html.text("Impressions")]), Html.th([], [Html.text("Removals")]), Html.th([], [Html.text("Errors")]), Html.th([], [Html.text("Long Tasks")])])]),
                                                            Html.tbody([Attr.id("ops-rum-body")], [Html.tr([], [Html.td([Attr.colspan(9), Attr.class("text-muted")], [Html.text("Waiting for client RUM beacons from mounted widgets…")])])]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "14px"), Attr.data("ops-panel", "jwks")],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("OIDC JWKS Signing Key Ring ("), Html.code([], [Html.text("/.well-known/jwks.json")]), Html.text(")")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Rotating promotes a brand-new Ed25519 keypair to active signing while retaining all previous public keys as verify-only (zero-downtime).")]),
                                                        ],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                                        [
                                                            Html.span([Attr.id("ops-active-kid"), Attr.class("pill pill-primary mono")], [Html.text("active: —")]),
                                                            Html.button([Attr.type_("button"), Attr.id("btn-session-login"), Attr.class("btn btn-sm")], [Html.text("Sign In (HttpOnly Cookie)")]),
                                                            Html.button([Attr.type_("button"), Attr.id("btn-pkce-demo-login"), Attr.class("btn btn-sm")], [Html.text("OIDC PKCE S256 Login")]),
                                                            Html.button([Attr.type_("button"), Attr.id("btn-step-up-elevate"), Attr.class("btn btn-sm")], [Html.text("Step-Up MFA (120s)")]),
                                                            Html.button([Attr.type_("button"), Attr.id("btn-session-logout"), Attr.class("btn btn-sm")], [Html.text("Sign Out Cookie")]),
                                                            Html.button([Attr.type_("button"), Attr.id("btn-rotate-ed25519"), Attr.class("btn btn-sm btn-primary")], [Html.text("Rotate Ed25519 Key")]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                            Html.div([Attr.id("ops-session-banner"), Attr.hidden(True), Attr.class("w-inline"), Attr.style("padding", "8px 10px"), Attr.style("background", "rgba(3,105,161,0.08)"), Attr.style("border", "1px solid rgba(3,105,161,0.3)"), Attr.style("border-radius", "6px"), Attr.style("font-size", "12px")], []),
                                            Html.div([Attr.id("ops-rotation-banner"), Attr.hidden(True), Attr.class("w-inline"), Attr.style("padding", "8px 10px"), Attr.style("background", "rgba(22,163,74,0.08)"), Attr.style("border", "1px solid rgba(22,163,74,0.3)"), Attr.style("border-radius", "6px"), Attr.style("font-size", "12px")], []),
                                            Html.div(
                                                [Attr.class("portico-table-wrap")],
                                                [
                                                    Html.table(
                                                        [Attr.class("portico-table portico-table-compact")],
                                                        [
                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Key ID ("), Html.code([], [Html.text("kid")]), Html.text(")")]), Html.th([], [Html.text("Key Type")]), Html.th([], [Html.text("Algorithm")]), Html.th([], [Html.text("Status")]), Html.th([], [Html.text("Public Key ("), Html.code([], [Html.text("x")]), Html.text(" base64url)")])])]),
                                                            Html.tbody([Attr.id("ops-jwks-body")], [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("Loading JWKS key ring…")])])]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "14px"), Attr.data("ops-panel", "resilience")],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Live Portlet Resilience & Fault Drills")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Tracks per-widget health transitions, degraded states, and automatic recovery.")]),
                                                        ],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                                        [
                                                            Html.span([Attr.id("ops-slot-counters"), Attr.class("pill mono")], [Html.text("failed: 0 · degraded: 0 · recovered: 0")]),
                                                            Html.a([Attr.class("btn btn-sm"), Attr.href("${home}?principal=${p}&iframe_fault=error")], [Html.text("Drill: Iframe 503")]),
                                                            Html.a([Attr.class("btn btn-sm"), Attr.href("${home}?principal=${p}&iframe_fault=degraded")], [Html.text("Drill: Iframe Degraded")]),
                                                            Html.a([Attr.class("btn btn-sm"), Attr.href("${home}?principal=${p}&render_fault=error")], [Html.text("Drill: Render-Slot 503")]),
                                                            Html.a([Attr.class("btn btn-sm"), Attr.href("${home}?principal=${p}&render_fault=degraded")], [Html.text("Drill: Render-Slot SSE")]),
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
                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Tile ID")]), Html.th([], [Html.text("Runtime")]), Html.th([], [Html.text("State")]), Html.th([], [Html.text("Code")]), Html.th([], [Html.text("Details")])])]),
                                                            Html.tbody([Attr.id("ops-slot-health-body")], [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("No portlet fault transitions reported yet — run a Fault Drill above or open the Dev Harness Drawer.")])])]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "14px"), Attr.data("ops-panel", "canary")],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Canary Widget Release Rings & Auto-Rollback")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Promote widgets to "), Html.code([], [Html.text("canary")]), Html.text(" ring; if RUM errors hit threshold (3), the watchdog automatically reverts to "), Html.code([], [Html.text("stable")]), Html.text(" and writes an audit record.")]),
                                                        ],
                                                    ),
                                                    Html.span([Attr.id("ops-canary-summary"), Attr.class("pill pill-primary mono")], [Html.text("canary active: 0")]),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-table-wrap")],
                                                [
                                                    Html.table(
                                                        [Attr.class("portico-table portico-table-compact")],
                                                        [
                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Widget")]), Html.th([], [Html.text("Ring")]), Html.th([], [Html.text("Stable / Canary")]), Html.th([], [Html.text("Errors / Threshold")]), Html.th([], [Html.text("Rollbacks")]), Html.th([], [Html.text("Control")])])]),
                                                            Html.tbody([Attr.id("ops-canary-body")], [Html.tr([], [Html.td([Attr.colspan(6), Attr.class("text-muted")], [Html.text("Loading canary widget registry…")])])]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "14px"), Attr.data("ops-panel", "canary")],
                                        [
                                            Html.div(
                                                [Attr.class("w-row"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                                                [
                                                    Html.div(
                                                        [],
                                                        [
                                                            Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Distributed Trace Spans")]),
                                                            Html.p([Attr.class("text-muted"), Attr.style("margin", "3px 0 0"), Attr.style("font-size", "12px")], [Html.text("Recent end-to-end request traces across portal operations with OpenTelemetry export.")]),
                                                        ],
                                                    ),
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                                        [
                                                            Html.span([Attr.id("ops-otlp-summary"), Attr.class("pill mono")], [Html.text("spans: 0")]),
                                                            Html.a([Attr.class("btn btn-sm"), Attr.href("/api/telemetry/otlp"), Attr.attr("target", "_blank"), Attr.attr("rel", "noopener")], [Html.text("Raw OTLP JSON")]),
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
                                                            Html.thead([], [Html.tr([], [Html.th([], [Html.text("Operation")]), Html.th([], [Html.text("Status")]), Html.th([], [Html.text("Duration")]), Html.th([], [Html.text("Tenant")]), Html.th([], [Html.text("Trace ID")])])]),
                                                            Html.tbody([Attr.id("ops-otlp-body")], [Html.tr([], [Html.td([Attr.colspan(5), Attr.class("text-muted")], [Html.text("Loading OTLP spans…")])])]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            Html.aside(
                                [Attr.id("ops-gov-rail"), Attr.class("portico-ops-rail w-stack"), Attr.aria_label("Governor Action Inbox and Guardrails")],
                                [
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "13px")],
                                        [
                                            Html.div(
                                                [Attr.class("w-row")],
                                                [
                                                    Html.span([Attr.class("portico-kpi-lbl")], [Html.text("Waiting on Governor")]),
                                                    Html.span([Attr.id("ops-waiting-count"), Attr.class("pill pill-warning mono"), Attr.style("font-size", "10px")], [Html.text("0")]),
                                                ],
                                            ),
                                            Html.div([Attr.id("ops-waiting-list"), Attr.class("w-stack"), Attr.style("gap", "8px")], [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Loading pending decisions…")])]),
                                            Html.button([Attr.type_("button"), Attr.id("btn-ops-open-inbox"), Attr.class("btn btn-sm"), Attr.attr("popovertarget", "portico-notif-popover")], [Html.text("Open Decision Inbox")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-card w-stack"), Attr.style("padding", "13px")],
                                        [
                                            Html.span([Attr.class("portico-kpi-lbl")], [Html.text("Guardrails Applying at Platform Level")]),
                                            Html.div(
                                                [Attr.class("portico-guardrail-row")],
                                                [
                                                    Html.span([Attr.class("pill pill-success mono"), Attr.style("font-size", "9.5px")], [Html.text("POLICY")]),
                                                    Html.span([], [Html.text("Separation of Duties required for Cedar policy promotions ("), Html.code([], [Html.text("approver != proposer")]), Html.text(")")]),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-guardrail-row")],
                                                [
                                                    Html.span([Attr.class("pill pill-primary mono"), Attr.style("font-size", "9.5px")], [Html.text("TRUST")]),
                                                    Html.span([], [Html.text("Zero-downtime key rotation and signed capability-to-gateway verification")]),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-guardrail-row")],
                                                [
                                                    Html.span([Attr.class("pill pill-warning mono"), Attr.style("font-size", "9.5px")], [Html.text("GUARD")]),
                                                    Html.span([], [Html.text("Read-Only Admin View-As blocks mutations with "), Html.code([], [Html.text("403 ERR_IMPERSONATION_READ_ONLY")])]),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("portico-guardrail-row")],
                                                [
                                                    Html.span([Attr.class("pill pill-accent mono"), Attr.style("font-size", "9.5px")], [Html.text("PRIVACY")]),
                                                    Html.span([], [Html.text("Edge + BFF PII query-param redaction across all widget RUM beacons")]),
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
    console_h = OpsViews.render_ops_console_html({ principal_slug: "carol", home_path: "/home" })
    slot_h = OpsViews.render_slot_health_tbody_html([
        {
            tile_id: "tile-1",
            runtime: "scoped-wc",
            state_upper: "FAILED",
            state_pill_class: "pill-danger",
            code: "HTTP_503",
            message: "Upstream unavailable",
        },
    ])
    canary_h = OpsViews.render_canary_tbody_html([
        {
            widget_id: "w-grid",
            slice_id: "core",
            is_canary: True,
            canary_percent: 25,
            stable_version: "1.0.0",
            canary_version: "1.1.0-rc1",
            canary_errors: 1,
            auto_rollback_threshold: 3,
            rollback_count: 0,
        },
    ])
    otlp_h = OpsViews.render_otlp_tbody_html([
        {
            span_id: "sp-1",
            operation: "GET /audit",
            status_label: "OK",
            status_pill_class: "pill-success",
            duration_ms: "1.4",
            tenant_id: "default",
            trace_id: "0123456789abcdef0123456789abcdef",
            trace_short: "0123456789",
            audit_trace_href: "/audit?trace_id=0123456789abcdef0123456789abcdef",
        },
    ])

    console_h.contains("data-ops-console-roc-ssr=\"true\"")
        and console_h.contains("Live Ops Telemetry &amp; OIDC JWKS Key Ring")
        and console_h.contains("ops-feature-flags-card")
        and console_h.contains("btn-ops-replay-projections")
        and console_h.contains("data-ops-tab=\"feature-flags\"")
        and console_h.contains("href=\"/home?principal=carol&amp;iframe_fault=error\"")
        and slot_h.contains("data-ops-slot-roc-ssr=\"true\"")
        and slot_h.contains("HTTP_503")
        and canary_h.contains("data-ops-canary-roc-ssr=\"true\"")
        and canary_h.contains("CANARY 25%")
        and canary_h.contains("Rollback Stable")
        and otlp_h.contains("data-ops-otlp-roc-ssr=\"true\"")
        and otlp_h.contains("GET /audit")
}
