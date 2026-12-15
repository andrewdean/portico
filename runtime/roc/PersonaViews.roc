# Pure Roc 0.1.0 SSR Views: `PersonaViews` (Core `portico-web`)
# Typed `web.Html` + `web.Attr` DSL for:
# - Persona Home (`/home`) hero bar, KPI strips, health matrix, lifecycle board, callout lists, and portlet grids
# - Composable Workspace (`/workspace`) header bar, view selector, widget catalog buttons, and grid container
# - Restricted-route access fallback CTAs
# Transpiled directly to zero-dependency Rust via `roc-forge build --emit=rs`

import web.Html
import web.Attr

PersonaViews :: {}.{
    RestrictedCta : {
        has_gov : Bool,
        gov_href : Str,
        gov_label : Str,
        home_href : Str,
    }

    WorkspaceViewOption : {
        key : Str,
        label : Str,
    }

    WorkspaceCatalogBtn : {
        widget_id : Str,
        label : Str,
        debug_tag : Str,
    }

    WorkspaceHeaderModel : {
        catalog_count : U64,
        view_options : List(WorkspaceViewOption),
        catalog_buttons : List(WorkspaceCatalogBtn),
    }

    PersonaSwitchPill : {
        persona_id : Str,
        short_label : Str,
        is_active : Bool,
    }

    PersonaQuickAction : {
        tone_class : Str,
        label : Str,
        start_workflow_def_id : Str,
        href : Str,
        read_only : Bool,
    }

    PersonaHeroModel : {
        short_label : Str,
        scope_label : Str,
        scope_href : Str,
        label : Str,
        tagline : Str,
        principal_name : Str,
        quick_actions : List(PersonaQuickAction),
        switchers : List(PersonaSwitchPill),
    }

    HomeCustomTabItem : {
        tab_id : Str,
        title : Str,
        tile_count : U64,
        is_active : Bool,
    }

    HomeWorkspaceChromeModel : {
        role_label : Str,
        active_tab_id : Str,
        read_only : Bool,
        custom_tabs : List(HomeCustomTabItem),
        catalog_buttons : List(WorkspaceCatalogBtn),
        principal_slug : Str,
    }

    KpiCardModel : {
        tone : Str,
        tone_class : Str,
        label : Str,
        delta : Str,
        value : Str,
        help_text : Str,
        drill_down_href : Str,
    }

    KpiStripSectionModel : {
        heading_id : Str,
        title : Str,
        subtitle : Str,
        cards : List(KpiCardModel),
    }

    HealthCellModel : {
        kind : Str,
        text : Str,
        tone : Str,
        tone_class : Str,
        progress_pct : U64,
        href : Str,
    }

    HealthRowModel : {
        id : Str,
        title : Str,
        subtitle : Str,
        drill_down_href : Str,
        row_tone : Str,
        row_class : Str,
        cells : List(HealthCellModel),
    }

    HealthMatrixSectionModel : {
        heading_id : Str,
        title : Str,
        subtitle : Str,
        columns : List(Str),
        rows : List(HealthRowModel),
    }

    LifecycleMetric : {
        key : Str,
        value : Str,
    }

    LifecycleItemModel : {
        id : Str,
        title : Str,
        status_label : Str,
        tone : Str,
        tone_class : Str,
        version : Str,
        runtime : Str,
        badges : List(Str),
        metrics : List(LifecycleMetric),
        start_workflow_def_id : Str,
        action_href : Str,
        action_label : Str,
        read_only : Bool,
    }

    LifecycleLaneModel : {
        id : Str,
        title : Str,
        subtitle : Str,
        tone : Str,
        tone_class : Str,
        items : List(LifecycleItemModel),
    }

    LifecycleBoardSectionModel : {
        heading_id : Str,
        title : Str,
        subtitle : Str,
        lanes : List(LifecycleLaneModel),
    }

    CalloutItemModel : {
        title : Str,
        body : Str,
        tone : Str,
        tone_class : Str,
        href : Str,
    }

    CalloutListSectionModel : {
        heading_id : Str,
        title : Str,
        subtitle : Str,
        items : List(CalloutItemModel),
    }

    PortletGridHeaderModel : {
        heading_id : Str,
        title : Str,
        subtitle : Str,
        show_clone : Bool,
        workspace_name : Str,
        clone_tiles_json : Str,
        read_only : Bool,
    }

    IframePortletSlotModel : {
        tile_id : Str,
        widget_id : Str,
        title : Str,
        zoomable : Str,
        channel : Str,
        cols : U64,
        iframe_src : Str,
    }

    SlotAttrPair : {
        name : Str,
        value : Str,
    }

    WcPortletSlotModel : {
        tile_id : Str,
        widget_id : Str,
        title : Str,
        runtime : Str,
        zoomable : Str,
        channel : Str,
        cols : U64,
        tag : Str,
        attrs : List(SlotAttrPair),
    }

    RestrictedCardModel : {
        action_label : Str,
        title : Str,
        denial_reason : Str,
        help_prefix : Str,
        role_code_1 : Str,
        role_code_2 : Str,
        help_suffix : Str,
        cta : RestrictedCta,
    }

    render_restricted_card_html : RestrictedCardModel -> Str
    render_restricted_card_html = |m| {
        gov_node =
            if m.cta.has_gov {
                Html.a([Attr.class("btn btn-primary"), Attr.href(m.cta.gov_href)], [Html.text("Switch to ${m.cta.gov_label}")])
            } else {
                Html.none({})
            }
        help_nodes =
            if m.role_code_2 == "" {
                [
                    Html.text(m.help_prefix),
                    Html.code([], [Html.text(m.role_code_1)]),
                    Html.text(m.help_suffix),
                ]
            } else {
                [
                    Html.text(m.help_prefix),
                    Html.code([], [Html.text(m.role_code_1)]),
                    Html.text(" or "),
                    Html.code([], [Html.text(m.role_code_2)]),
                    Html.text(m.help_suffix),
                ]
            }
        Html.to_html(
            Html.section(
                [Attr.class("portico-card"), Attr.data("restricted-roc-ssr", "true")],
                [
                    Html.div(
                        [Attr.class("portico-restricted")],
                        [
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.span([Attr.class("pill pill-warning")], [Html.text("ERR_ACTION_FORBIDDEN")]),
                                    Html.span([Attr.class("pill")], [Html.text(m.action_label)]),
                                ],
                            ),
                            Html.h2([Attr.class("portico-restricted-title")], [Html.text(m.title)]),
                            Html.p([Attr.class("portico-restricted-reason")], [Html.text(m.denial_reason)]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "0")], help_nodes),
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    gov_node,
                                    Html.a([Attr.class("btn"), Attr.href(m.cta.home_href)], [Html.text("Back to Home")]),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        )
    }

    render_restricted_cta_html : RestrictedCta -> Str
    render_restricted_cta_html = |cta| {
        gov_node =
            if cta.has_gov {
                Html.a([Attr.class("btn btn-primary"), Attr.href(cta.gov_href)], [Html.text("Switch to ${cta.gov_label}")])
            } else {
                Html.none({})
            }
        Html.to_html(
            Html.fragment([
                gov_node,
                Html.a([Attr.class("btn"), Attr.href(cta.home_href)], [Html.text("Back to Home")]),
            ])
        )
    }

    render_workspace_header_html : WorkspaceHeaderModel -> Str
    render_workspace_header_html = |m| {
        opt_nodes =
            if m.view_options.len() == 0 {
                [Html.option([Attr.value("default")], [Html.text("Default Workspace")])]
            } else {
                m.view_options
                |> List.map(|o| Html.option([Attr.value(o.key)], [Html.text(o.label)]))
            }
        btn_nodes =
            m.catalog_buttons
            |> List.map(|b|
                Html.button(
                    [Attr.class("btn btn-sm"), Attr.data("add-widget", b.widget_id)],
                    [
                        Html.text("+ ${b.label}"),
                        if b.debug_tag == "" {
                            Html.none({})
                        } else {
                            Html.span([Attr.class("portico-ui-debug")], [Html.text(" (${b.debug_tag})")])
                        },
                    ],
                )
            )
        Html.to_html(
            Html.div(
                [Attr.class("portico-compose-bar portico-ws-header"), Attr.data("workspace-roc-ssr", "true")],
                [
                    Html.div(
                        [Attr.class("portico-ws-top-row")],
                        [
                            Html.div(
                                [Attr.id("portico-workspace-tabs"), Attr.class("portico-ws-tabs"), Attr.role("tablist"), Attr.aria_label("Open Workspace Views")],
                                [],
                            ),
                            Html.div(
                                [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                [
                                    Html.select(
                                        [
                                            Attr.id("workspace-view-select"),
                                            Attr.class("input mono"),
                                            Attr.aria_label("Workspace View"),
                                            Attr.style("height", "26px"),
                                            Attr.style("font-size", "11.5px"),
                                        ],
                                        opt_nodes,
                                    ),
                                    Html.button([Attr.id("workspace-new-view-btn"), Attr.type_("button"), Attr.class("btn btn-sm")], [Html.text("+ New View")]),
                                    Html.button([Attr.id("workspace-delete-view-btn"), Attr.type_("button"), Attr.class("btn btn-sm")], [Html.text("Delete")]),
                                    Html.button(
                                        [
                                            Attr.id("workspace-split-toggle"),
                                            Attr.type_("button"),
                                            Attr.class("btn btn-sm"),
                                            Attr.aria_pressed(False),
                                            Attr.title("Toggle drag-to-resize Split-Pane comparison for first two tiles"),
                                        ],
                                        [Html.text("Split Compare")],
                                    ),
                                    Html.button([Attr.id("workspace-reset-btn"), Attr.class("btn btn-sm")], [Html.text("Reset")]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("portico-compose-catalog")],
                        [
                            Html.span([Attr.id("workspace-tier-badge"), Attr.class("pill pill-locked mono"), Attr.style("font-size", "10px")], [Html.text("3-Tier Locked")]),
                            Html.span([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Catalog (${m.catalog_count.to_str()}):")]),
                            Html.fragment(btn_nodes),
                        ],
                    ),
                ],
            )
        )
    }

    render_workspace_grid_html : Str -> Str
    render_workspace_grid_html = |principal_slug|
        Html.to_html(
            Html.section(
                [
                    Attr.id("portico-composable-grid"),
                    Attr.class("portico-grid"),
                    Attr.data("screen", "workspace"),
                    Attr.data("composition", "composable"),
                    Attr.data("principal", principal_slug),
                ],
                [],
            )
        )

    render_persona_hero_html : PersonaHeroModel -> Str
    render_persona_hero_html = |hero| {
        trimmed_name = hero.principal_name.trim()
        greeting_title =
            if trimmed_name == "" {
                hero.label
            } else {
                "Welcome back, ${trimmed_name}"
            }
        action_nodes =
            hero.quick_actions
            |> List.map(|a|
                if a.start_workflow_def_id != "" {
                    Html.button(
                        [
                            Attr.type_("button"),
                            Attr.class(a.tone_class),
                            Attr.data("start-workflow", a.start_workflow_def_id),
                            Attr.disabled(a.read_only),
                        ],
                        [Html.text(a.label)],
                    )
                } else if a.href == "#dev-harness" {
                    Html.button(
                        [
                            Attr.type_("button"),
                            Attr.class(a.tone_class),
                            Attr.data("open-dev-harness", "true"),
                        ],
                        [Html.text(a.label)],
                    )
                } else if a.href != "" {
                    Html.a([Attr.class(a.tone_class), Attr.href(a.href)], [Html.text(a.label)])
                } else {
                    Html.none({})
                }
            )
        switcher_nodes =
            hero.switchers
            |> List.map(|sw|
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class(if sw.is_active { "portico-persona-pill is-active" } else { "portico-persona-pill" }),
                        Attr.data("persona-switch", sw.persona_id),
                        Attr.aria_pressed(sw.is_active),
                        if sw.is_active { Attr.attr("aria-current", "page") } else { Attr.none({}) },
                    ],
                    [Html.text(sw.short_label)],
                )
            )
        role_stat_node =
            if hero.label == "" {
                Html.none({})
            } else {
                Html.span([Attr.class("portico-cat-stat")], [Html.strong([], [Html.text(hero.label)])])
            }
        scope_stat_nodes =
            if hero.scope_label == "" {
                []
            } else if hero.scope_href != "" {
                [
                    if hero.label != "" { Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]) } else { Html.none({}) },
                    Html.span([Attr.class("portico-cat-stat")], [
                        Html.a([Attr.href(hero.scope_href)], [Html.text("Scope: ${hero.scope_label}")]),
                    ]),
                ]
            } else {
                [
                    if hero.label != "" { Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]) } else { Html.none({}) },
                    Html.span([Attr.class("portico-cat-stat")], [Html.text("Scope: ${hero.scope_label}")]),
                ]
            }
        switcher_inline_node =
            if hero.switchers.len() > 1 {
                Html.nav([Attr.class("portico-persona-switcher"), Attr.aria_label("Eligible Persona Views")], switcher_nodes)
            } else {
                Html.none({})
            }
        Html.to_html(
            Html.header(
                [
                    Attr.class("portico-catalog-header-bar portico-page-header-bar"),
                    Attr.aria_label("Personal Home Overview"),
                    Attr.title(hero.tagline),
                    Attr.data("persona-roc-ssr", "true"),
                ],
                [
                    Html.div(
                        [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                        [
                            Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text(greeting_title)]),
                            Html.div(
                                [Attr.class("portico-catalog-stats portico-page-stats")],
                                [
                                    role_stat_node,
                                    Html.fragment(scope_stat_nodes),
                                ],
                            ),
                            switcher_inline_node,
                        ],
                    ),
                    Html.div([Attr.class("portico-catalog-header-actions portico-page-header-actions")], action_nodes),
                ],
            )
        )
    }

    render_home_tablist_html : HomeWorkspaceChromeModel -> Str
    render_home_tablist_html = |m| {
        overview_active = m.active_tab_id == "" or m.active_tab_id == "overview"
        lock_svg =
            Html.svg(
                [
                    Attr.class("portico-home-tab-lock"),
                    Attr.attr("viewBox", "0 0 16 16"),
                    Attr.width("12"),
                    Attr.height("12"),
                    Attr.attr("aria-hidden", "true"),
                ],
                [
                    Html.node(
                        "path",
                        [
                            Attr.attr("fill", "currentColor"),
                            Attr.attr("d", "M11.5 7V5a3.5 3.5 0 1 0-7 0v2H3.5A1.5 1.5 0 0 0 2 8.5v5A1.5 1.5 0 0 0 3.5 15h9a1.5 1.5 0 0 0 1.5-1.5v-5A1.5 1.5 0 0 0 12.5 7h-1Zm-5.5 0V5a2 2 0 1 1 4 0v2H6Z"),
                        ],
                        [],
                    ),
                ],
            )
        custom_tab_nodes =
            m.custom_tabs
            |> List.map(|t|
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.role("tab"),
                        Attr.id("portico-home-tab-${t.tab_id}"),
                        Attr.class(if t.is_active { "portico-catalog-tab is-active" } else { "portico-catalog-tab" }),
                        Attr.attr("aria-selected", if t.is_active { "true" } else { "false" }),
                        Attr.attr("aria-controls", "portico-home-panel-custom"),
                        Attr.data("home-tab", t.tab_id),
                    ],
                    [
                        Html.span([Attr.class("portico-home-tab-label")], [Html.text(t.title)]),
                        Html.span([Attr.class("portico-home-tab-count mono")], [Html.text(t.tile_count.to_str())]),
                    ],
                )
            )
        new_tab_controls =
            if m.read_only {
                Html.none({})
            } else {
                Html.div(
                    [Attr.class("portico-home-tabs-actions")],
                    [
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.id("portico-home-new-tab-btn"),
                                Attr.class("btn btn-sm portico-home-new-tab-btn"),
                                Attr.title("Add a configurable personal workspace tab"),
                            ],
                            [Html.text("+ New Tab")],
                        ),
                        Html.form(
                            [Attr.id("portico-home-new-tab-form"), Attr.class("portico-home-new-tab-form"), Attr.hidden(True)],
                            [
                                Html.input(
                                    [
                                        Attr.id("portico-home-new-tab-input"),
                                        Attr.type_("text"),
                                        Attr.class("portico-wf-control portico-home-tab-input"),
                                        Attr.placeholder("Tab name (e.g. My Analytics)…"),
                                        Attr.attr("maxlength", "40"),
                                        Attr.aria_label("New custom tab name"),
                                    ],
                                    [],
                                ),
                                Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Create")]),
                                Html.button([Attr.type_("button"), Attr.id("portico-home-new-tab-cancel"), Attr.class("btn btn-sm")], [Html.text("Cancel")]),
                            ],
                        ),
                    ],
                )
            }
        Html.to_html(
            Html.div(
                [Attr.class("portico-home-tabs-bar"), Attr.data("home-tabs-roc-ssr", "true")],
                [
                    Html.div(
                        [
                            Attr.id("portico-home-tablist"),
                            Attr.class("portico-domain-tablist portico-home-tablist"),
                            Attr.role("tablist"),
                            Attr.aria_label("Home Workspace Tabs"),
                        ],
                        [
                            Html.button(
                                [
                                    Attr.type_("button"),
                                    Attr.role("tab"),
                                    Attr.id("portico-home-tab-overview"),
                                    Attr.class(if overview_active { "portico-catalog-tab is-active" } else { "portico-catalog-tab" }),
                                    Attr.attr("aria-selected", if overview_active { "true" } else { "false" }),
                                    Attr.attr("aria-controls", "portico-home-panel-overview"),
                                    Attr.data("home-tab", "overview"),
                                    Attr.data("locked-tab", "true"),
                                    Attr.title("Standard ${m.role_label} overview — locked so everyone in this role sees the same KPIs"),
                                ],
                                [
                                    Html.span([], [Html.text("Overview")]),
                                    lock_svg,
                                ],
                            ),
                            Html.fragment(custom_tab_nodes),
                        ],
                    ),
                    new_tab_controls,
                ],
            )
        )
    }

    render_home_custom_panel_html : HomeWorkspaceChromeModel -> Str
    render_home_custom_panel_html = |m| {
        overview_active = m.active_tab_id == "" or m.active_tab_id == "overview"
        picker_buttons =
            m.catalog_buttons
            |> List.map(|b|
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("portico-home-picker-item"),
                        Attr.data("home-add-widget", b.widget_id),
                        Attr.data("widget-label", b.label),
                    ],
                    [
                        Html.span([Attr.class("portico-home-picker-title")], [Html.text(b.label)]),
                        Html.span([Attr.class("portico-home-picker-meta mono")], [Html.text(b.debug_tag)]),
                        Html.span([Attr.class("portico-home-picker-add")], [Html.text("+ Add")]),
                    ],
                )
            )
        toolbar_actions =
            if m.read_only {
                Html.div(
                    [Attr.class("portico-home-tab-toolbar-actions")],
                    [
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.id("portico-home-split-toggle"),
                                Attr.class("btn btn-sm"),
                                Attr.aria_pressed(False),
                            ],
                            [Html.text("Split Compare")],
                        ),
                    ],
                )
            } else {
                Html.div(
                    [Attr.class("portico-home-tab-toolbar-actions")],
                    [
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.id("portico-home-toggle-picker-btn"),
                                Attr.class("btn btn-sm btn-primary"),
                                Attr.attr("aria-expanded", "false"),
                                Attr.attr("aria-controls", "portico-home-portlet-picker"),
                            ],
                            [Html.text("+ Add Portlet")],
                        ),
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.id("portico-home-split-toggle"),
                                Attr.class("btn btn-sm"),
                                Attr.aria_pressed(False),
                                Attr.title("Compare the first two portlets side by side"),
                            ],
                            [Html.text("Split Compare")],
                        ),
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.id("portico-home-rename-btn"),
                                Attr.class("btn btn-sm"),
                            ],
                            [Html.text("Rename")],
                        ),
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.id("portico-home-delete-tab-btn"),
                                Attr.class("btn btn-sm portico-btn-danger-outline"),
                            ],
                            [Html.text("Delete Tab")],
                        ),
                    ],
                )
            }
        picker_node =
            if m.read_only {
                Html.none({})
            } else {
                Html.div(
                    [
                        Attr.id("portico-home-portlet-picker"),
                        Attr.class("portico-home-portlet-picker"),
                        Attr.hidden(True),
                    ],
                    [
                        Html.div(
                            [Attr.class("portico-home-picker-head")],
                            [
                                Html.div(
                                    [Attr.class("portico-home-picker-head-copy")],
                                    [
                                        Html.strong([], [Html.text("Entitled Portlets (${m.catalog_buttons.len().to_str()})")]),
                                        Html.span([Attr.class("text-muted")], [Html.text("Click any portlet to add it to this tab.")]),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("portico-home-picker-head-controls")],
                                    [
                                        Html.input(
                                            [
                                                Attr.id("portico-home-picker-filter"),
                                                Attr.type_("search"),
                                                Attr.class("portico-wf-control portico-home-picker-search"),
                                                Attr.placeholder("Filter portlets…"),
                                                Attr.aria_label("Filter entitled portlets"),
                                            ],
                                            [],
                                        ),
                                        Html.button(
                                            [Attr.type_("button"), Attr.id("portico-home-picker-close"), Attr.class("btn btn-sm")],
                                            [Html.text("Done")],
                                        ),
                                    ],
                                ),
                            ],
                        ),
                        Html.div([Attr.id("portico-home-picker-list"), Attr.class("portico-home-picker-grid")], picker_buttons),
                    ],
                )
            }
        Html.to_html(
            Html.section(
                [
                    Attr.id("portico-home-panel-custom"),
                    Attr.class("w-stack portico-home-custom-panel"),
                    Attr.role("tabpanel"),
                    Attr.attr("aria-labelledby", "portico-home-tab-overview"),
                    Attr.data("home-custom-panel", "true"),
                    Attr.hidden(overview_active),
                ],
                [
                    Html.div(
                        [Attr.class("portico-home-tab-toolbar")],
                        [
                            Html.div(
                                [Attr.class("portico-home-tab-toolbar-title")],
                                [
                                    Html.h2([Attr.id("portico-home-active-tab-title"), Attr.class("portico-home-custom-title")], [Html.text("Custom Tab")]),
                                    Html.span([Attr.id("portico-home-active-tab-meta"), Attr.class("text-muted mono"), Attr.style("font-size", "12px")], [Html.text("0 portlets")]),
                                    Html.form(
                                        [Attr.id("portico-home-rename-form"), Attr.class("portico-home-rename-form"), Attr.hidden(True)],
                                        [
                                            Html.input(
                                                [
                                                    Attr.id("portico-home-rename-input"),
                                                    Attr.type_("text"),
                                                    Attr.class("portico-wf-control portico-home-tab-input"),
                                                    Attr.attr("maxlength", "40"),
                                                    Attr.aria_label("Rename custom tab"),
                                                ],
                                                [],
                                            ),
                                            Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Save")]),
                                            Html.button([Attr.type_("button"), Attr.id("portico-home-rename-cancel"), Attr.class("btn btn-sm")], [Html.text("Cancel")]),
                                        ],
                                    ),
                                ],
                            ),
                            toolbar_actions,
                        ],
                    ),
                    picker_node,
                    Html.div(
                        [Attr.id("portico-home-custom-empty"), Attr.class("portico-card portico-home-custom-empty"), Attr.hidden(True)],
                        [
                            Html.p([Attr.class("portico-home-custom-empty-title")], [Html.text("This custom tab has no portlets yet.")]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "0")], [Html.text("Select any entitled portlet from the catalog above to build your personal view. Your changes are saved automatically.")]),
                        ],
                    ),
                    Html.div(
                        [
                            Attr.id("portico-home-custom-grid"),
                            Attr.class("portico-grid"),
                            Attr.data("home-custom-grid", "true"),
                            Attr.data("principal", m.principal_slug),
                        ],
                        [],
                    ),
                ],
            )
        )
    }

    render_kpi_strip_section_html : KpiStripSectionModel -> Str
    render_kpi_strip_section_html = |sec| {
        card_nodes =
            sec.cards
            |> List.map(|c| {
                foot_copy =
                    if c.delta == "" {
                        c.help_text
                    } else if c.help_text == "" {
                        c.delta
                    } else {
                        "${c.delta} · ${c.help_text}"
                    }
                Html.article(
                    [Attr.class("portico-kpi-card ${c.tone_class}"), Attr.data("tone", c.tone)],
                    [
                        Html.span([Attr.class("portico-kpi-card-label")], [Html.text(c.label)]),
                        Html.div([Attr.class("portico-kpi-card-value")], [Html.text(c.value)]),
                        Html.div(
                            [Attr.class("portico-kpi-card-foot")],
                            [
                                Html.span([], [Html.text(foot_copy)]),
                                if c.drill_down_href == "" {
                                    Html.none({})
                                } else {
                                    Html.a([Attr.class("portico-kpi-link"), Attr.href(c.drill_down_href)], [Html.text("Drill down →")])
                                },
                            ],
                        ),
                    ],
                )
            })
        Html.to_html(
            Html.section(
                [Attr.class("w-stack"), Attr.attr("aria-labelledby", sec.heading_id), Attr.data("persona-section", "kpi_strip")],
                [
                    Html.div(
                        [Attr.class("w-row")],
                        [
                            Html.div(
                                [],
                                [
                                    Html.h2([Attr.id(sec.heading_id), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text(sec.title)]),
                                    Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")], [Html.text(sec.subtitle)]),
                                ],
                            ),
                        ],
                    ),
                    Html.div([Attr.class("portico-kpi-strip is-persona")], card_nodes),
                ],
            )
        )
    }

    render_health_matrix_section_html : HealthMatrixSectionModel -> Str
    render_health_matrix_section_html = |sec| {
        th_nodes =
            sec.columns
            |> List.map(|col| Html.th([], [Html.text(col)]))
        row_nodes =
            sec.rows
            |> List.map(|r| {
                title_node =
                    if r.drill_down_href != "" {
                        Html.a([Attr.class("portico-kpi-link"), Attr.href(r.drill_down_href)], [Html.text(r.title)])
                    } else {
                        Html.strong([], [Html.text(r.title)])
                    }
                cell_nodes =
                    r.cells
                    |> List.map(|cell| {
                        inner =
                            if cell.kind == "meter" {
                                Html.span(
                                    [Attr.class("portico-meter")],
                                    [
                                        Html.span(
                                            [Attr.class("portico-meter-track")],
                                            [Html.span([Attr.class("portico-meter-fill ${cell.tone_class}"), Attr.style("width", "${cell.progress_pct.to_str()}%")], [])],
                                        ),
                                        Html.span([Attr.class("portico-meter-val")], [Html.text(cell.text)]),
                                    ],
                                )
                            } else if cell.kind == "pill" {
                                Html.span([Attr.class("portico-health-pill ${cell.tone_class}"), Attr.data("health", cell.tone)], [Html.text(cell.text)])
                            } else if cell.kind == "link" {
                                Html.a([Attr.class("portico-kpi-link"), Attr.href(cell.href)], [Html.text(cell.text)])
                            } else {
                                Html.text(cell.text)
                            }
                        Html.td([], [inner])
                    })
                Html.keyed(
                    "tr",
                    "hm-${r.id}",
                    [Attr.data("row-id", r.id), Attr.data("health", r.row_tone)],
                    [
                        Html.td(
                            [],
                            [
                                Html.div([], [title_node]),
                                Html.div([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text(r.subtitle)]),
                            ],
                        ),
                        Html.td([], [Html.span([Attr.class("portico-health-pill ${r.row_class}"), Attr.data("health", r.row_tone)], [Html.text(r.row_tone)])]),
                        Html.fragment(cell_nodes),
                    ],
                )
            })
        Html.to_html(
            Html.section(
                [Attr.class("w-stack"), Attr.attr("aria-labelledby", sec.heading_id), Attr.data("persona-section", "health_matrix")],
                [
                    Html.div(
                        [Attr.class("w-row")],
                        [
                            Html.div(
                                [],
                                [
                                    Html.h2([Attr.id(sec.heading_id), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text(sec.title)]),
                                    Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")], [Html.text(sec.subtitle)]),
                                ],
                            ),
                            Html.span([Attr.class("pill mono")], [Html.text("${sec.rows.len().to_str()} tracked")]),
                        ],
                    ),
                    Html.div(
                        [Attr.class("portico-health-matrix")],
                        [
                            Html.table(
                                [Attr.aria_label(sec.title)],
                                [
                                    Html.thead(
                                        [],
                                        [
                                            Html.tr(
                                                [],
                                                [
                                                    Html.th([], [Html.text("Asset / Domain")]),
                                                    Html.th([], [Html.text("Status")]),
                                                    Html.fragment(th_nodes),
                                                ],
                                            ),
                                        ],
                                    ),
                                    Html.tbody([], row_nodes),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        )
    }

    render_lifecycle_board_section_html : LifecycleBoardSectionModel -> Str
    render_lifecycle_board_section_html = |sec| {
        lane_nodes =
            sec.lanes
            |> List.map(|lane| {
                item_nodes =
                    lane.items
                    |> List.map(|item| {
                        badge_nodes =
                            item.badges
                            |> List.map(|b| Html.span([Attr.class("pill mono")], [Html.text(b)]))
                        metric_nodes =
                            item.metrics
                            |> List.map(|m|
                                Html.span(
                                    [],
                                    [
                                        Html.span([Attr.class("text-muted")], [Html.text("${m.key}: ")]),
                                        Html.strong([Attr.class("mono")], [Html.text(m.value)]),
                                    ],
                                )
                            )
                        cta_node =
                            if item.start_workflow_def_id != "" {
                                Html.button(
                                    [
                                        Attr.type_("button"),
                                        Attr.class("btn btn-sm btn-primary"),
                                        Attr.data("start-workflow", item.start_workflow_def_id),
                                        Attr.disabled(item.read_only),
                                    ],
                                    [Html.text(item.action_label)],
                                )
                            } else if item.action_href != "" {
                                Html.a([Attr.class("btn btn-sm"), Attr.href(item.action_href)], [Html.text(item.action_label)])
                            } else {
                                Html.none({})
                            }
                        Html.keyed(
                            "article",
                            "lc-${item.id}",
                            [Attr.class("portico-product-card"), Attr.data("lifecycle-item", item.id)],
                            [
                                Html.div(
                                    [Attr.class("portico-product-card-head")],
                                    [
                                        Html.h4([Attr.class("portico-product-card-title")], [Html.text(item.title)]),
                                        Html.span([Attr.class("portico-health-pill ${item.tone_class}"), Attr.data("health", item.tone)], [Html.text(item.status_label)]),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("portico-product-badges")],
                                    [
                                        Html.span([Attr.class("pill mono")], [Html.text("v${item.version}")]),
                                        Html.span([Attr.class("pill pill-accent mono")], [Html.text(item.runtime)]),
                                        Html.fragment(badge_nodes),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("portico-product-card-foot")],
                                    [
                                        Html.div([Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "10px")], metric_nodes),
                                        cta_node,
                                    ],
                                ),
                            ],
                        )
                    })
                Html.keyed(
                    "div",
                    "lane-${lane.id}",
                    [Attr.class("portico-lifecycle-lane"), Attr.data("lane-id", lane.id)],
                    [
                        Html.div(
                            [Attr.class("portico-lifecycle-lane-head")],
                            [
                                Html.div(
                                    [],
                                    [
                                        Html.h3([Attr.class("portico-lifecycle-lane-title")], [Html.text(lane.title)]),
                                        Html.div([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text(lane.subtitle)]),
                                    ],
                                ),
                                Html.span([Attr.class("portico-health-pill ${lane.tone_class}"), Attr.data("health", lane.tone)], [Html.text(lane.items.len().to_str())]),
                            ],
                        ),
                        Html.fragment(item_nodes),
                    ],
                )
            })
        Html.to_html(
            Html.section(
                [Attr.class("w-stack"), Attr.attr("aria-labelledby", sec.heading_id), Attr.data("persona-section", "lifecycle_board")],
                [
                    Html.div(
                        [],
                        [
                            Html.h2([Attr.id(sec.heading_id), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text(sec.title)]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")], [Html.text(sec.subtitle)]),
                        ],
                    ),
                    Html.div([Attr.class("portico-lifecycle-board")], lane_nodes),
                ],
            )
        )
    }

    render_callout_list_section_html : CalloutListSectionModel -> Str
    render_callout_list_section_html = |sec| {
        item_nodes =
            sec.items
            |> List.map(|item|
                Html.article(
                    [Attr.class("portico-card w-stack"), Attr.style("grid-column", "span 6"), Attr.style("gap", "6px"), Attr.data("tone", item.tone)],
                    [
                        Html.div(
                            [Attr.class("w-row")],
                            [
                                Html.strong([Attr.style("font-size", "13.5px")], [Html.text(item.title)]),
                                Html.span([Attr.class("portico-health-pill ${item.tone_class}"), Attr.data("health", item.tone)], [Html.text(item.tone)]),
                            ],
                        ),
                        Html.p([Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "12.5px")], [Html.text(item.body)]),
                        if item.href == "" {
                            Html.none({})
                        } else {
                            Html.a([Attr.class("portico-kpi-link"), Attr.href(item.href)], [Html.text("Open →")])
                        },
                    ],
                )
            )
        Html.to_html(
            Html.section(
                [Attr.class("w-stack"), Attr.attr("aria-labelledby", sec.heading_id), Attr.data("persona-section", "callout_list")],
                [
                    Html.div(
                        [],
                        [
                            Html.h2([Attr.id(sec.heading_id), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text(sec.title)]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")], [Html.text(sec.subtitle)]),
                        ],
                    ),
                    Html.div([Attr.class("portico-grid")], item_nodes),
                ],
            )
        )
    }

    render_portlet_grid_header_html : PortletGridHeaderModel -> Str
    render_portlet_grid_header_html = |m| {
        clone_node =
            if m.show_clone {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("btn btn-sm"),
                        Attr.data("clone-persona-workspace", "true"),
                        Attr.data("workspace-name", m.workspace_name),
                        Attr.data("tiles", m.clone_tiles_json),
                        Attr.disabled(m.read_only),
                    ],
                    [Html.text("Customize in Workspace")],
                )
            } else {
                Html.none({})
            }
        Html.to_html(
            Html.div(
                [Attr.class("w-row")],
                [
                    Html.div(
                        [],
                        [
                            Html.h2([Attr.id(m.heading_id), Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text(m.title)]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12.5px")], [Html.text(m.subtitle)]),
                        ],
                    ),
                    clone_node,
                ],
            )
        )
    }

    render_portlet_empty_html : {} -> Str
    render_portlet_empty_html = |{}|
        Html.to_html(
            Html.div(
                [Attr.class("portico-card text-muted"), Attr.style("grid-column", "span 12"), Attr.style("font-size", "13px")],
                [Html.text("No entitled portlets are available for this persona under your current access policies.")],
            )
        )

    render_iframe_portlet_slot_html : IframePortletSlotModel -> Str
    render_iframe_portlet_slot_html = |s|
        Html.to_html(
            Html.node(
                "portico-iframe-slot",
                [
                    Attr.attr("tile-id", s.tile_id),
                    Attr.attr("widget-id", s.widget_id),
                    Attr.title(s.title),
                    Attr.attr("runtime", "iframe"),
                    Attr.attr("zoomable", s.zoomable),
                    Attr.attr("channel", s.channel),
                    Attr.style("--portico-cols", s.cols.to_str()),
                ],
                [
                    Html.node(
                        "iframe",
                        [
                            Attr.class("portico-iframe"),
                            Attr.attr("sandbox", "allow-scripts allow-same-origin"),
                            Attr.attr("src", s.iframe_src),
                            Attr.title(s.title),
                        ],
                        [],
                    ),
                ],
            )
        )

    render_wc_portlet_slot_html : WcPortletSlotModel -> Str
    render_wc_portlet_slot_html = |s| {
        child_attrs =
            s.attrs
            |> List.map(|a| Attr.attr(a.name, a.value))
        Html.to_html(
            Html.node(
                "portico-slot",
                [
                    Attr.attr("tile-id", s.tile_id),
                    Attr.attr("widget-id", s.widget_id),
                    Attr.title(s.title),
                    Attr.attr("runtime", s.runtime),
                    Attr.attr("zoomable", s.zoomable),
                    Attr.attr("channel", s.channel),
                    Attr.style("--portico-cols", s.cols.to_str()),
                ],
                [Html.node(s.tag, child_attrs, [])],
            )
        )
    }
    UserProfileTabItem : {
        tab_id : Str,
        title : Str,
        tile_count : U64,
        open_href : Str,
    }

    UserProfilePageModel : {
        principal_slug : Str,
        full_name : Str,
        initials : Str,
        mention_initials : Str,
        mention_full_name : Str,
        title : Str,
        department : Str,
        email : Str,
        role_label : Str,
        scope_label : Str,
        tenant_id : Str,
        read_only : Bool,
        theme : Str,
        density : Str,
        locale : Str,
        timezone : Str,
        default_catalog_density : Str,
        default_marketplace_view : Str,
        default_home_tab : Str,
        sidebar_collapsed : Bool,
        notify_mentions : Bool,
        notify_email_digest : Bool,
        home_href : Str,
        saved_tabs : List(UserProfileTabItem),
        pinned_count : U64,
        recents_count : U64,
        storage_driver : Str,
    }

    profile_checkbox_attrs : Str, Bool, Bool -> List(Attr.Attribute({}))
    profile_checkbox_attrs = |name, is_checked, is_disabled| {
        base = [Attr.type_("checkbox"), Attr.name(name), Attr.disabled(is_disabled)]
        if is_checked {
            base |> List.concat([Attr.attr("checked", "checked")])
        } else {
            base
        }
    }

    render_profile_tab_row : UserProfileTabItem, Bool -> Html.VNode({})
    render_profile_tab_row = |t, read_only| {
        portlets_lbl = if t.tile_count == 1 { "1 portlet" } else { "${t.tile_count.to_str()} portlets" }
        del_btn =
            if read_only {
                Html.none({})
            } else {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("btn btn-sm"),
                        Attr.data("profile-delete-tab", t.tab_id),
                        Attr.data("profile-delete-tab-title", t.title),
                    ],
                    [Html.text("Delete")],
                )
            }
        Html.div(
            [Attr.class("w-row portico-profile-tab-row"), Attr.data("profile-saved-tab", t.tab_id)],
            [
                Html.div(
                    [Attr.class("w-stack"), Attr.style("gap", "2px")],
                    [
                        Html.strong([], [Html.text(t.title)]),
                        Html.span([Attr.class("text-muted mono"), Attr.style("font-size", "11.5px")], [Html.text("id: ${t.tab_id} · ${portlets_lbl}")]),
                    ],
                ),
                Html.div(
                    [Attr.class("w-inline"), Attr.style("gap", "6px")],
                    [
                        Html.a([Attr.class("btn btn-sm"), Attr.href(t.open_href)], [Html.text("Open Tab →")]),
                        del_btn,
                    ],
                ),
            ],
        )
    }

    render_user_profile_page_html : UserProfilePageModel -> Str
    render_user_profile_page_html = |m| {
        avatar_text = if m.initials == "" { "USR" } else { m.initials }
        meta_line =
            if m.title != "" and m.department != "" {
                "${m.title} · ${m.department}"
            } else if m.title != "" {
                m.title
            } else if m.department != "" {
                m.department
            } else {
                m.role_label
            }
        email_node =
            if m.email == "" {
                Html.none({})
            } else {
                Html.span([Attr.class("text-muted mono"), Attr.style("font-size", "12px")], [Html.text(m.email)])
            }
        default_tab_opts =
            [Html.option([Attr.value("overview"), Attr.selected(m.default_home_tab == "overview" or m.default_home_tab == "")], [Html.text("Overview (Role Default)")])]
                |> List.concat(
                    m.saved_tabs
                        |> List.map(|t| Html.option([Attr.value(t.tab_id), Attr.selected(m.default_home_tab == t.tab_id)], [Html.text(t.title)])),
                )
        saved_tab_nodes =
            if m.saved_tabs.is_empty() {
                [
                    Html.div(
                        [Attr.class("text-muted"), Attr.style("font-size", "12.5px"), Attr.style("padding", "6px 0")],
                        [Html.text("No custom Home tabs saved yet. Create one below or from your Home workspace — tabs are persisted across sessions and loaded whenever you are active.")],
                    ),
                ]
            } else {
                m.saved_tabs |> List.map(|t| render_profile_tab_row(t, m.read_only))
            }
        new_tab_form =
            if m.read_only {
                Html.none({})
            } else {
                Html.form(
                    [Attr.id("portico-profile-new-tab-form"), Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap")],
                    [
                        Html.input(
                            [
                                Attr.id("profile-new-tab-title"),
                                Attr.type_("text"),
                                Attr.name("title"),
                                Attr.class("portico-wf-control"),
                                Attr.style("flex", "1"),
                                Attr.style("min-width", "200px"),
                                Attr.placeholder("New Home tab name (e.g. Daily Risk Monitor)"),
                                Attr.attr("required", "required"),
                            ],
                            [],
                        ),
                        Html.button([Attr.type_("submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("+ Add Saved Tab")]),
                    ],
                )
            }

        Html.to_html(
            Html.div(
                [
                    Attr.class("w-stack portico-profile-page"),
                    Attr.style("gap", "14px"),
                    Attr.data("screen", "user-profile"),
                    Attr.data("profile-roc-ssr", "true"),
                    Attr.data("principal", m.principal_slug),
                ],
                [
                    Html.header(
                        [Attr.class("portico-catalog-header-bar portico-page-header-bar"), Attr.aria_label("User Profile Summary")],
                        [
                            Html.div(
                                [Attr.class("portico-catalog-header-lead portico-page-header-lead")],
                                [
                                    Html.div([Attr.class("portico-profile-avatar mono"), Attr.attr("aria-hidden", "true")], [Html.text(avatar_text)]),
                                    Html.h1([Attr.class("portico-catalog-header-title portico-page-header-title")], [Html.text(m.full_name)]),
                                    Html.span([Attr.class("pill pill-primary mono"), Attr.data("profile-initials", m.initials)], [Html.text(m.initials)]),
                                    Html.div(
                                        [Attr.class("portico-catalog-stats portico-page-stats")],
                                        [
                                            Html.span([Attr.class("portico-cat-stat")], [Html.strong([], [Html.text(m.role_label)])]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat"), Attr.title(meta_line)], [Html.text("Scope: ${m.scope_label}")]),
                                            Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                            Html.span([Attr.class("portico-cat-stat mono"), Attr.title("Mention by initials or full name")], [Html.text("${m.mention_initials} / ${m.mention_full_name}")]),
                                            if m.email == "" {
                                                Html.none({})
                                            } else {
                                                Html.fragment([
                                                    Html.span([Attr.class("portico-cat-stat-div"), Attr.attr("aria-hidden", "true")], [Html.text("·")]),
                                                    email_node,
                                                ])
                                            },
                                        ],
                                    ),
                                ],
                            ),
                            Html.div(
                                [Attr.class("portico-catalog-header-actions portico-page-header-actions")],
                                [
                                    Html.a([Attr.class("btn btn-sm btn-primary"), Attr.href(m.home_href)], [Html.text("Open My Home →")]),
                                ],
                            ),
                        ],
                    ),
                    Html.div(
                        [Attr.class("portico-profile-grid")],
                        [
                            Html.section(
                                [Attr.class("portico-card w-stack"), Attr.style("gap", "12px"), Attr.aria_label("Saved User Preferences")],
                                [
                                    Html.div(
                                        [Attr.class("w-row")],
                                        [
                                            Html.div(
                                                [],
                                                [
                                                    Html.h2([Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("Saved Preferences")]),
                                                    Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12px")], [Html.text("Persisted to your profile and automatically loaded whenever you are active.")]),
                                                ],
                                            ),
                                            Html.span([Attr.class("pill mono portico-ui-debug")], [Html.text(m.storage_driver)]),
                                        ],
                                    ),
                                    Html.form(
                                        [Attr.id("portico-profile-prefs-form"), Attr.class("w-stack"), Attr.style("gap", "10px")],
                                        [
                                            Html.div(
                                                [Attr.class("portico-profile-form-grid")],
                                                [
                                                    Html.label(
                                                        [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Theme")]),
                                                            Html.select(
                                                                [Attr.name("theme"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)],
                                                                [
                                                                    Html.option([Attr.value("system"), Attr.selected(m.theme == "system")], [Html.text("System Default")]),
                                                                    Html.option([Attr.value("light"), Attr.selected(m.theme == "light")], [Html.text("Light")]),
                                                                    Html.option([Attr.value("dark"), Attr.selected(m.theme == "dark")], [Html.text("Dark")]),
                                                                    Html.option([Attr.value("high-contrast"), Attr.selected(m.theme == "high-contrast")], [Html.text("High Contrast")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Interface Density")]),
                                                            Html.select(
                                                                [Attr.name("density"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)],
                                                                [
                                                                    Html.option([Attr.value("compact"), Attr.selected(m.density == "compact")], [Html.text("Compact")]),
                                                                    Html.option([Attr.value("comfortable"), Attr.selected(m.density == "comfortable")], [Html.text("Comfortable")]),
                                                                    Html.option([Attr.value("spacious"), Attr.selected(m.density == "spacious")], [Html.text("Spacious")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Locale")]),
                                                            Html.select(
                                                                [Attr.name("locale"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)],
                                                                [
                                                                    Html.option([Attr.value("en-US"), Attr.selected(m.locale == "en-US")], [Html.text("English (US)")]),
                                                                    Html.option([Attr.value("de-DE"), Attr.selected(m.locale == "de-DE")], [Html.text("Deutsch (DE)")]),
                                                                    Html.option([Attr.value("ja-JP"), Attr.selected(m.locale == "ja-JP")], [Html.text("日本語 (JP)")]),
                                                                    Html.option([Attr.value("ar-SA"), Attr.selected(m.locale == "ar-SA")], [Html.text("العربية (SA)")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Timezone")]),
                                                            Html.select(
                                                                [Attr.name("timezone"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)],
                                                                [
                                                                    Html.option([Attr.value("America/New_York"), Attr.selected(m.timezone == "America/New_York")], [Html.text("America/New_York (ET)")]),
                                                                    Html.option([Attr.value("America/Los_Angeles"), Attr.selected(m.timezone == "America/Los_Angeles")], [Html.text("America/Los_Angeles (PT)")]),
                                                                    Html.option([Attr.value("Europe/London"), Attr.selected(m.timezone == "Europe/London")], [Html.text("Europe/London (GMT/BST)")]),
                                                                    Html.option([Attr.value("Asia/Tokyo"), Attr.selected(m.timezone == "Asia/Tokyo")], [Html.text("Asia/Tokyo (JST)")]),
                                                                    Html.option([Attr.value("UTC"), Attr.selected(m.timezone == "UTC")], [Html.text("UTC")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Default Data Catalog Density")]),
                                                            Html.select(
                                                                [Attr.name("default_catalog_density"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)],
                                                                [
                                                                    Html.option([Attr.value("compact"), Attr.selected(m.default_catalog_density == "compact")], [Html.text("Compact (High Density)")]),
                                                                    Html.option([Attr.value("comfortable"), Attr.selected(m.default_catalog_density == "comfortable")], [Html.text("Comfortable")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                        [
                                                            Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Default Marketplace View")]),
                                                            Html.select(
                                                                [Attr.name("default_marketplace_view"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)],
                                                                [
                                                                    Html.option([Attr.value("table"), Attr.selected(m.default_marketplace_view == "table")], [Html.text("List (High Density)")]),
                                                                    Html.option([Attr.value("cards"), Attr.selected(m.default_marketplace_view == "cards")], [Html.text("Cards")]),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                            Html.label(
                                                [Attr.class("w-stack"), Attr.style("gap", "4px")],
                                                [
                                                    Html.span([Attr.style("font-size", "12px"), Attr.style("font-weight", "600")], [Html.text("Default Home Page Tab")]),
                                                    Html.select([Attr.name("default_home_tab"), Attr.class("portico-wf-control"), Attr.disabled(m.read_only)], default_tab_opts),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("w-stack"), Attr.style("gap", "6px")],
                                                [
                                                    Html.label(
                                                        [Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("font-size", "12.5px")],
                                                        [
                                                            Html.input(profile_checkbox_attrs("sidebar_collapsed", m.sidebar_collapsed, m.read_only), []),
                                                            Html.span([], [Html.text("Start with sidebar collapsed")]),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("font-size", "12.5px")],
                                                        [
                                                            Html.input(profile_checkbox_attrs("notify_mentions", m.notify_mentions, m.read_only), []),
                                                            Html.span([], [Html.text("Notify on @initials (${m.mention_initials}) and @full-name (${m.mention_full_name}) mentions")]),
                                                        ],
                                                    ),
                                                    Html.label(
                                                        [Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("font-size", "12.5px")],
                                                        [
                                                            Html.input(profile_checkbox_attrs("notify_email_digest", m.notify_email_digest, m.read_only), []),
                                                            Html.span([], [Html.text("Receive daily governance & workflow SLA summary digest")]),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                            Html.div(
                                                [Attr.class("w-inline"), Attr.style("gap", "10px"), Attr.style("align-items", "center")],
                                                [
                                                    Html.button([Attr.type_("submit"), Attr.id("btn-profile-save-prefs"), Attr.class("btn btn-sm btn-primary"), Attr.disabled(m.read_only)], [Html.text("Save Preferences")]),
                                                    Html.span([Attr.id("portico-profile-save-status"), Attr.class("text-muted"), Attr.style("font-size", "12px"), Attr.role("status")], []),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            Html.section(
                                [Attr.class("portico-card w-stack"), Attr.style("gap", "12px"), Attr.aria_label("Saved Home Page Tabs")],
                                [
                                    Html.div(
                                        [Attr.class("w-row")],
                                        [
                                            Html.div(
                                                [],
                                                [
                                                    Html.h2([Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("Saved Home Page Tabs")]),
                                                    Html.p([Attr.class("text-muted"), Attr.style("margin", "2px 0 0"), Attr.style("font-size", "12px")], [Html.text("Your custom Home tabs and portlets persist across sessions and reload whenever you sign in.")]),
                                                ],
                                            ),
                                            Html.span([Attr.class("pill mono")], [Html.text("${m.saved_tabs.len().to_str()} custom")]),
                                        ],
                                    ),
                                    Html.div(
                                        [Attr.class("w-row portico-profile-tab-row")],
                                        [
                                            Html.div(
                                                [Attr.class("w-stack"), Attr.style("gap", "2px")],
                                                [
                                                    Html.div(
                                                        [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                                        [
                                                            Html.strong([], [Html.text("Overview")]),
                                                            Html.span([Attr.class("pill pill-info mono"), Attr.style("font-size", "10px")], [Html.text("Role Default · Locked")]),
                                                        ],
                                                    ),
                                                    Html.span([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text("Standardized KPIs and governance inbox for ${m.role_label}")]),
                                                ],
                                            ),
                                            Html.a([Attr.class("btn btn-sm"), Attr.href(m.home_href)], [Html.text("Open →")]),
                                        ],
                                    ),
                                    Html.div([Attr.id("portico-profile-tabs-list"), Attr.class("w-stack"), Attr.style("gap", "8px")], saved_tab_nodes),
                                    new_tab_form,
                                    Html.div(
                                        [Attr.class("text-muted mono"), Attr.style("font-size", "11.5px"), Attr.style("padding-top", "6px"), Attr.style("border-top", "1px solid var(--border-subtle)")],
                                        [Html.text("Pinned shortcuts: ${m.pinned_count.to_str()} · Recent screens: ${m.recents_count.to_str()} · Tenant: ${m.tenant_id}")],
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
    cta_h = PersonaViews.render_restricted_cta_html({
        has_gov: True,
        gov_href: "/ops?principal=alice",
        gov_label: "Alice (Governor)",
        home_href: "/home?principal=bob",
    })
    ws_h = PersonaViews.render_workspace_header_html({
        catalog_count: 1,
        view_options: [{ key: "desk", label: "Desk View" }],
        catalog_buttons: [{ widget_id: "kpi-tile", label: "kpi-tile", debug_tag: "roc-wc" }],
    })
    hero_single = PersonaViews.render_persona_hero_html({
        short_label: "Owner",
        scope_label: "Investment Group (IG)",
        scope_href: "/domains/ig?principal=alice",
        label: "Data Owner",
        tagline: "Domain accountability",
        principal_name: "Alice Chen",
        quick_actions: [{ tone_class: "btn btn-sm btn-primary", label: "Markets", start_workflow_def_id: "", href: "/markets?principal=alice", read_only: False }],
        switchers: [{ persona_id: "data_owner", short_label: "Owner", is_active: True }],
    })
    hero_multi = PersonaViews.render_persona_hero_html({
        short_label: "Governor",
        scope_label: "Enterprise",
        scope_href: "/domains?principal=carol",
        label: "Enterprise Data Governor",
        tagline: "Policy, trust, and SLA oversight",
        principal_name: "Carol Vance",
        quick_actions: [{ tone_class: "btn btn-sm btn-primary", label: "Review Audits", start_workflow_def_id: "", href: "/audit?principal=carol", read_only: False }],
        switchers: [
            { persona_id: "data_governor", short_label: "Governor", is_active: True },
            { persona_id: "data_owner", short_label: "Owner", is_active: False },
        ],
    })
    home_tabs_h = PersonaViews.render_home_tablist_html({
        role_label: "Data Owner",
        active_tab_id: "overview",
        read_only: False,
        custom_tabs: [{ tab_id: "my-analytics", title: "My Analytics", tile_count: 2, is_active: False }],
        catalog_buttons: [{ widget_id: "venue-chart", label: "Venue Chart", debug_tag: "roc-wc · Zoomable" }],
        principal_slug: "alice",
    })
    home_panel_h = PersonaViews.render_home_custom_panel_html({
        role_label: "Data Owner",
        active_tab_id: "overview",
        read_only: False,
        custom_tabs: [{ tab_id: "my-analytics", title: "My Analytics", tile_count: 2, is_active: False }],
        catalog_buttons: [{ widget_id: "venue-chart", label: "Venue Chart", debug_tag: "roc-wc · Zoomable" }],
        principal_slug: "alice",
    })
    profile_h = PersonaViews.render_user_profile_page_html({
        principal_slug: "jack",
        full_name: "Jack Brewer",
        initials: "JXB",
        mention_initials: "@jxb",
        mention_full_name: "@Jack-Brewer",
        title: "Portfolio Analytics Consumer",
        department: "Client Group",
        email: "jack.brewer@example.com",
        role_label: "Data Consumer",
        scope_label: "Client Group",
        tenant_id: "tenant-default",
        read_only: False,
        theme: "dark",
        density: "compact",
        locale: "en-US",
        timezone: "America/New_York",
        default_catalog_density: "compact",
        default_marketplace_view: "table",
        default_home_tab: "daily-risk",
        sidebar_collapsed: False,
        notify_mentions: True,
        notify_email_digest: False,
        home_href: "/home?principal=jack",
        saved_tabs: [{ tab_id: "daily-risk", title: "Daily Risk Monitor", tile_count: 2, open_href: "/home?principal=jack&tab=daily-risk" }],
        pinned_count: 3,
        recents_count: 4,
        storage_driver: "postgresql+valkey",
    })
    cta_h.contains("Switch to Alice (Governor)")
        and ws_h.contains("data-add-widget=\"kpi-tile\"")
        and ws_h.contains("data-workspace-roc-ssr=\"true\"")
        and hero_single.contains("data-persona-roc-ssr=\"true\"")
        and hero_single.contains("Welcome back, Alice Chen")
        and hero_single.contains("Data Owner")
        and hero_single.contains("Scope: Investment Group (IG)")
        and !hero_single.contains("portico-persona-switcher")
        and !hero_single.contains("Principal:")
        and !hero_single.contains("pill pill-primary")
        and hero_multi.contains("Welcome back, Carol Vance")
        and hero_multi.contains("portico-persona-switcher")
        and hero_multi.contains("aria-current=\"page\"")
        and !hero_multi.contains("Principal:")
        and home_tabs_h.contains("data-home-tab=\"overview\"")
        and home_tabs_h.contains("data-locked-tab=\"true\"")
        and home_tabs_h.contains("My Analytics")
        and home_tabs_h.contains("portico-home-new-tab-btn")
        and home_panel_h.contains("data-home-add-widget=\"venue-chart\"")
        and home_panel_h.contains("portico-home-custom-grid")
        and profile_h.contains("data-screen=\"user-profile\"")
        and profile_h.contains("Jack Brewer")
        and profile_h.contains("data-profile-initials=\"JXB\"")
        and profile_h.contains("@jxb")
        and profile_h.contains("@Jack-Brewer")
        and profile_h.contains("Daily Risk Monitor")
        and profile_h.contains("name=\"notify_mentions\" checked")
}
