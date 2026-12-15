# Pure Roc 0.1.0 SSR Views: `ShellViews` (Core `portico-web`)
# Typed `web.Html` + `web.Attr` DSL for the entire Portico Portal Shell Chrome:
# - Sticky topbar, impersonation & session-expiry banners, brand logo, search bar, controls, principal switcher, OBO controls
# - Collapsible left navigation rail with dynamic slice groups, badges, and footer utilities
# - Breadcrumb bar, sibling route popover, identity strip, and Dev MFE Override banner
# - Popovers, drawers, and modals: Preferences, Notification Center, Contextual AI Copilot, Quick-Peek,
#   Dev Harness, Workflow Drawer, Keyboard Shortcuts dialog, Mobile Navigation dialog, and Toast container
# Transpiled directly to zero-dependency Rust via `roc-forge build --emit=rs`

import web.Html
import web.Attr

ShellViews :: {}.{
    SelectOpt : {
        value : Str,
        label : Str,
        selected : Bool,
    }

    NavItemModel : {
        nav_id : Str,
        href : Str,
        icon_id : Str,
        label : Str,
        short_badge : Str,
        tooltip : Str,
        title : Str,
        is_active : Bool,
        badge_text : Str,
        badge_topic : Str,
        is_workflow_count : Bool,
    }

    NavGroupModel : {
        name : Str,
        items : List(NavItemModel),
    }

    SiblingLinkModel : {
        href : Str,
        icon_id : Str,
        label : Str,
        is_active : Bool,
    }

    ShellTopbarModel : {
        is_impersonating : Bool,
        display_name : Str,
        principal_slug : Str,
        impersonator : Str,
        home_href : Str,
        brand_name : Str,
        brand_logo_src : Str,
        brand_subtitle : Str,
        ops_href : Str,
        slice_count : U64,
        total_policies : U64,
        view_as_options : List(SelectOpt),
        principal_options : List(SelectOpt),
        has_delegation : Bool,
        delegation_id : Str,
        obo_revoked : Bool,
        show_demo_guide : Bool,
        notification_count : U64,
    }

    ShellSidenavModel : {
        groups : List(NavGroupModel),
        composition_mode : Str,
        total_policies : U64,
        can_use_dev_harness : Bool,
        profile_href : Str,
        is_profile_active : Bool,
    }

    ShellMainHeaderModel : {
        breadcrumb_group : Str,
        breadcrumb_page : Str,
        breadcrumb_dynamic : Str,
        sibling_links : List(SiblingLinkModel),
        display_name : Str,
        user_initials : Str,
        profile_href : Str,
        role_badge : Str,
        auth_source : Str,
        has_delegation : Bool,
        delegation_id : Str,
        obo_revoked : Bool,
        has_mfe_override : Bool,
        override_slice_id : Str,
        override_manifest_url : Str,
        override_clear_href : Str,
    }

    TenantBtnModel : {
        tenant_id : Str,
        label : Str,
    }

    ShellOverlaysModel : {
        active_path : Str,
        principal_slug : Str,
        home_href : Str,
        brand_name : Str,
        dev_default_sym : Str,
        dev_default_slice : Str,
        can_use_dev_harness : Bool,
        portal_ui_debug : Bool,
        show_demo_guide : Bool,
        tenant_buttons : List(TenantBtnModel),
        nav_groups : List(NavGroupModel),
    }

    svg_icon : Str -> Html.VNode({})
    svg_icon = |icon_id|
        Html.svg(
            [Attr.class("portico-icon"), Attr.width("16"), Attr.height("16"), Attr.attr("aria-hidden", "true")],
            [Html.node("use", [Attr.href("#${icon_id}")], [])],
        )

    render_nav_groups : List(NavGroupModel) -> List(Html.VNode({}))
    render_nav_groups = |groups|
        groups
        |> List.map(|grp| {
            item_nodes =
                grp.items
                |> List.map(|it| {
                    short_badge_node =
                        if it.short_badge == "" {
                            Html.none({})
                        } else {
                            Html.span(
                                [
                                    Attr.class("pill"),
                                    Attr.style("margin-inline-start", "6px"),
                                    Attr.style("font-size", "10px"),
                                    Attr.style("padding", "0 5px"),
                                ],
                                [Html.text(it.short_badge)],
                            )
                        }
                    badge_node =
                        if it.badge_text == "" {
                            Html.none({})
                        } else {
                            Html.span(
                                [
                                    Attr.class("side-nav-badge"),
                                    if it.badge_topic == "" { Attr.none({}) } else { Attr.data("badge-topic", it.badge_topic) },
                                    if it.is_workflow_count { Attr.data("workflow-open-count", "true") } else { Attr.none({}) },
                                ],
                                [Html.text(it.badge_text)],
                            )
                        }
                    Html.a(
                        [
                            Attr.class(if it.is_active { "side-nav-link is-active" } else { "side-nav-link" }),
                            Attr.href(it.href),
                            Attr.data("nav-id", it.nav_id),
                            Attr.data("tooltip", it.tooltip),
                            Attr.title(it.title),
                        ],
                        [
                            Html.span([Attr.class("side-nav-icon")], [svg_icon(it.icon_id)]),
                            Html.span([Attr.class("side-nav-label")], [Html.text(it.label), short_badge_node]),
                            badge_node,
                        ],
                    )
                })
            Html.div(
                [Attr.class("side-nav-group")],
                [
                    Html.div([Attr.class("side-nav-heading")], [Html.text(grp.name)]),
                    Html.fragment(item_nodes),
                ],
            )
        })

    render_shell_topbar_html : ShellTopbarModel -> Str
    render_shell_topbar_html = |m| {
        imp_banner =
            if m.is_impersonating {
                Html.div(
                    [Attr.id("portico-impersonation-banner"), Attr.class("portico-impersonation-banner"), Attr.role("alert")],
                    [
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "8px")],
                            [
                                Html.span(
                                    [
                                        Attr.class("pill"),
                                        Attr.style("background", "#111827"),
                                        Attr.style("color", "#fbbf24"),
                                        Attr.style("border-color", "#111827"),
                                    ],
                                    [Html.text("READ-ONLY IMPERSONATION")],
                                ),
                                Html.span(
                                    [],
                                    [
                                        Html.text("VIEWING AS "),
                                        Html.strong([], [Html.text(m.display_name)]),
                                        Html.text(" (${m.principal_slug}) · Impersonated by "),
                                        Html.code([], [Html.text(m.impersonator)]),
                                        Html.text(" · All mutations blocked ("),
                                        Html.code([], [Html.text("403 ERR_IMPERSONATION_READ_ONLY")]),
                                        Html.text(")"),
                                    ],
                                ),
                            ],
                        ),
                        Html.button([Attr.id("btn-exit-impersonation"), Attr.type_("button"), Attr.class("btn btn-sm")], [Html.text("Exit View As")]),
                    ],
                )
            } else {
                Html.none({})
            }
        brand_logo =
            if m.brand_logo_src == "" {
                Html.strong([Attr.class("portico-brand-title")], [Html.text(m.brand_name)])
            } else {
                Html.node("img", [Attr.attr("src", m.brand_logo_src), Attr.attr("alt", m.brand_name)], [])
            }
        brand_sub =
            if m.brand_subtitle == "" {
                Html.none({})
            } else {
                Html.span([Attr.class("portico-brand-sub portico-ui-debug")], [Html.text(m.brand_subtitle)])
            }
        view_as_node =
            if m.view_as_options.len() == 0 {
                Html.none({})
            } else {
                opts =
                    m.view_as_options
                    |> List.map(|o| Html.option([Attr.value(o.value), Attr.selected(o.selected)], [Html.text(o.label)]))
                Html.select(
                    [
                        Attr.id("view-as-select"),
                        Attr.class("portico-principal-select"),
                        Attr.aria_label("View As Read-Only Impersonation"),
                        Attr.title("Read-Only Admin View As Impersonation"),
                    ],
                    opts,
                )
            }
        principal_opts =
            m.principal_options
            |> List.map(|o| Html.option([Attr.value(o.value), Attr.selected(o.selected)], [Html.text(o.label)]))
        obo_btn =
            if m.has_delegation {
                Html.button(
                    [
                        Attr.id("obo-revoke-btn"),
                        Attr.class(if m.obo_revoked { "portico-obo-btn is-revoked" } else { "portico-obo-btn" }),
                        Attr.data("delegation", m.delegation_id),
                        Attr.data("revoked", if m.obo_revoked { "true" } else { "false" }),
                    ],
                    [Html.text(if m.obo_revoked { "Restore OBO" } else { "Revoke OBO" })],
                )
            } else {
                Html.none({})
            }

        demo_guide_btn =
            if m.show_demo_guide {
                Html.button(
                    [
                        Attr.id("btn-demo-guide-toggle"),
                        Attr.type_("button"),
                        Attr.class("portico-demo-guide-btn"),
                        Attr.data("feature-flag", "ui.demo_guide"),
                        Attr.title("Open Guided Demo Scenarios & Stakeholder Feedback Drawer (Ctrl+Shift+G)"),
                    ],
                    [svg_icon("portico-ic-book-open"), Html.span([], [Html.text("Guided Demo")])],
                )
            } else {
                Html.none({})
            }

        Html.to_html(
            Html.fragment([
                Html.div(
                    [Attr.class("portico-sticky-chrome"), Attr.data("shell-topbar-roc-ssr", "true")],
                    [
                        imp_banner,
                        Html.div(
                            [Attr.id("portico-session-expiry-banner"), Attr.class("portico-session-expiry-banner"), Attr.hidden(True), Attr.role("alert")],
                            [
                                Html.span(
                                    [Attr.id("portico-session-expiry-text")],
                                    [
                                        Html.text("Session expires soon — renew your "),
                                        Html.span([Attr.class("portico-ui-debug")], [Html.text("HttpOnly EdDSA ")]),
                                        Html.text("session to keep working."),
                                    ],
                                ),
                                Html.button([Attr.id("btn-session-renew"), Attr.type_("button"), Attr.class("btn btn-sm btn-primary")], [Html.text("Renew Session")]),
                            ],
                        ),
                        Html.header(
                            [Attr.class("portico-topbar")],
                            [
                                Html.div(
                                    [Attr.class("portico-topbar-left")],
                                    [
                                        Html.button([Attr.id("btn-mobile-nav"), Attr.type_("button"), Attr.class("portico-top-icon-btn portico-icon-only portico-mobile-nav-btn"), Attr.aria_label("Open Navigation Menu"), Attr.title("Navigation Menu")], [svg_icon("portico-ic-menu")]),
                                        Html.a([Attr.class("portico-brand"), Attr.href(m.home_href)], [brand_logo, brand_sub]),
                                        Html.div([Attr.class("portico-topbar-search")], [Html.node("portico-search-bar", [Attr.attr("principal", m.principal_slug), Attr.attr("api-base", "")], [])]),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("portico-topbar-controls")],
                                    [
                                        Html.a(
                                            [Attr.id("portico-health-pill"), Attr.class("portico-health-pill portico-ui-debug"), Attr.href(m.ops_href), Attr.title("View Live Ops telemetry & capability health")],
                                            [
                                                Html.span([Attr.class("portico-status-dot is-ok")], []),
                                                Html.span(
                                                    [Attr.class("portico-health-pill-text")],
                                                    [
                                                        Html.text("${m.slice_count.to_str()} capabilities · "),
                                                        Html.strong([Attr.data("live-policy-count", "true")], [Html.text(m.total_policies.to_str())]),
                                                        Html.text(" rules"),
                                                    ],
                                                ),
                                            ],
                                        ),
                                        demo_guide_btn,
                                        Html.button([Attr.id("btn-copilot-toggle"), Attr.type_("button"), Attr.class("portico-top-cta-btn"), Attr.title("Open Envoy AI Agent Drawer (Ctrl+Shift+K)")], [svg_icon("portico-ic-sparkles"), Html.span([], [Html.text("Envoy")])]),
                                        Html.button([Attr.id("btn-zen-toggle"), Attr.type_("button"), Attr.class("portico-top-icon-btn portico-icon-only"), Attr.aria_label("Toggle Focus / Zen Mode (Shift+Z)"), Attr.title("Focus / Zen Mode (Shift+Z)")], [svg_icon("portico-ic-maximize")]),
                                        Html.button(
                                            [Attr.id("btn-notifications-toggle"), Attr.type_("button"), Attr.class("portico-top-icon-btn"), Attr.attr("popovertarget", "portico-notif-popover"), Attr.aria_label("Unified Notification Inbox"), Attr.title("Unified Notification Inbox")],
                                            [svg_icon("portico-ic-bell"), Html.span([Attr.id("portico-notif-badge"), Attr.class("portico-notif-badge"), Attr.data("count", m.notification_count.to_str())], [Html.text(m.notification_count.to_str())])],
                                        ),
                                        Html.button([Attr.id("btn-prefs-toggle"), Attr.type_("button"), Attr.class("portico-top-icon-btn portico-icon-only"), Attr.attr("popovertarget", "portico-prefs-popover"), Attr.aria_label("Display, Theme & Developer Preferences"), Attr.title("Preferences, Theme & Tools")], [svg_icon("portico-ic-sliders")]),
                                        view_as_node,
                                        Html.select(
                                            [
                                                Attr.id("principal-switcher"),
                                                Attr.class("portico-principal-select"),
                                                Attr.aria_label("Switch Portal Principal"),
                                                Attr.disabled(m.is_impersonating),
                                                if m.is_impersonating { Attr.title("Exit View As to switch principal") } else { Attr.none({}) },
                                            ],
                                            principal_opts,
                                        ),
                                        obo_btn,
                                    ],
                                ),
                            ],
                        ),
                    ],
                ),
                Html.button([Attr.id("portico-zen-exit-pill"), Attr.type_("button"), Attr.class("portico-zen-exit-pill")], [Html.text("Exit Zen Mode (Shift+Z)")]),
            ])
        )
    }

    render_shell_sidenav_html : ShellSidenavModel -> Str
    render_shell_sidenav_html = |m| {
        dev_harness_nav_btn =
            if m.can_use_dev_harness {
                Html.button([Attr.type_("button"), Attr.id("btn-side-dev-harness"), Attr.class("side-nav-link side-nav-footer-btn"), Attr.data("tooltip", "Dev Harness"), Attr.title("Dev Harness Drawer (Ctrl+Shift+D)")], [Html.span([Attr.class("side-nav-icon")], [svg_icon("portico-ic-terminal")]), Html.span([Attr.class("side-nav-label")], [Html.text("Dev Harness")])])
            } else {
                Html.none({})
            }
        Html.to_html(
            Html.aside(
                [Attr.class("side-nav"), Attr.id("portico-side-nav"), Attr.aria_label("Platform Navigation"), Attr.data("shell-sidenav-roc-ssr", "true")],
                [
                    Html.div(
                        [Attr.class("side-nav-header")],
                        [
                            Html.button([Attr.id("btn-pin-current"), Attr.type_("button"), Attr.class("side-nav-icon-btn side-nav-pin-toggle"), Attr.aria_label("Pin current screen"), Attr.title("Pin current screen to sidebar")], [svg_icon("portico-ic-pin")]),
                            Html.button([Attr.id("btn-rail-toggle"), Attr.type_("button"), Attr.class("side-nav-icon-btn"), Attr.aria_label("Collapse sidebar (Cmd+B)"), Attr.title("Collapse / Expand Sidebar (Cmd+B or [)")], [svg_icon("portico-ic-chevron-left")]),
                        ],
                    ),
                    Html.div(
                        [Attr.class("side-nav-scroll")],
                        [
                            Html.div([Attr.id("portico-pinned-recents-rail"), Attr.class("side-nav-pins"), Attr.hidden(True)], []),
                            Html.fragment(render_nav_groups(m.groups)),
                        ],
                    ),
                    Html.div(
                        [Attr.class("side-nav-footer")],
                        [
                            Html.a(
                                [
                                    Attr.id("nav-link-profile"),
                                    Attr.href(m.profile_href),
                                    Attr.class(if m.is_profile_active { "side-nav-link side-nav-footer-btn is-active" } else { "side-nav-link side-nav-footer-btn" }),
                                    Attr.data("tooltip", "Profile"),
                                    Attr.title("User Profile, Initials, Preferences & Saved Home Tabs"),
                                ],
                                [Html.span([Attr.class("side-nav-icon")], [svg_icon("portico-ic-user")]), Html.span([Attr.class("side-nav-label")], [Html.text("Profile")])],
                            ),
                            Html.button([Attr.type_("button"), Attr.class("side-nav-link side-nav-footer-btn"), Attr.attr("popovertarget", "portico-prefs-popover"), Attr.data("tooltip", "Preferences"), Attr.title("Quick Preferences, Theme & Density")], [Html.span([Attr.class("side-nav-icon")], [svg_icon("portico-ic-sliders")]), Html.span([Attr.class("side-nav-label")], [Html.text("Preferences")])]),
                            dev_harness_nav_btn,
                            Html.button([Attr.type_("button"), Attr.id("btn-side-shortcuts"), Attr.class("side-nav-link side-nav-footer-btn"), Attr.data("tooltip", "Shortcuts (?)"), Attr.title("Keyboard Shortcuts (?)")], [Html.span([Attr.class("side-nav-icon")], [svg_icon("portico-ic-keyboard")]), Html.span([Attr.class("side-nav-label")], [Html.text("Shortcuts")]), Html.span([Attr.class("side-nav-badge")], [Html.text("?")])]),
                            Html.div(
                                [Attr.class("side-nav-meta portico-ui-debug")],
                                [
                                    Html.span([Attr.class("portico-status-dot is-ok")], []),
                                    Html.span([Attr.class("side-nav-meta-text")], [Html.span([Attr.class("mono")], [Html.text(m.composition_mode)]), Html.text(" · ${m.total_policies.to_str()} rules")]),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        )
    }

    render_shell_main_header_html : ShellMainHeaderModel -> Str
    render_shell_main_header_html = |m| {
        sibling_nodes =
            m.sibling_links
            |> List.map(|s|
                Html.a(
                    [Attr.class(if s.is_active { "portico-bc-item is-active" } else { "portico-bc-item" }), Attr.href(s.href)],
                    [
                        if s.icon_id == "" {
                            Html.span([], [Html.text(s.label)])
                        } else {
                            Html.span([Attr.class("portico-bc-item-lead")], [svg_icon(s.icon_id), Html.span([], [Html.text(s.label)])])
                        },
                    ],
                )
            )
        dyn_bc =
            if m.breadcrumb_dynamic == "" {
                Html.none({})
            } else {
                Html.fragment([
                    Html.span([], [Html.text("/")]),
                    Html.span([Attr.id("portico-breadcrumb-dynamic"), Attr.class("bc-dynamic")], [Html.text(m.breadcrumb_dynamic)]),
                ])
            }
        cookie_pill =
            if m.auth_source == "cookie-session" {
                Html.span([Attr.id("portico-cookie-session-pill"), Attr.class("pill pill-success mono portico-ui-debug")], [Html.text("HTTPONLY COOKIE")])
            } else if m.auth_source == "impersonation" {
                Html.span([Attr.id("portico-cookie-session-pill"), Attr.class("pill pill-warning mono")], [Html.text("VIEW-AS READ-ONLY")])
            } else {
                Html.none({})
            }
        obo_pill =
            if !m.has_delegation {
                Html.none({})
            } else if m.obo_revoked {
                Html.span([Attr.id("obo-status-pill"), Attr.class("pill pill-danger")], [Html.text("OBO REVOKED")])
            } else {
                Html.span([Attr.id("obo-status-pill"), Attr.class("pill pill-warning")], [Html.text("OBO ACTIVE · ${m.delegation_id}")])
            }
        override_banner =
            if !m.has_mfe_override {
                Html.none({})
            } else {
                Html.div(
                    [
                        Attr.id("portico-mfe-override-banner"),
                        Attr.class("portico-card"),
                        Attr.style("display", "flex"),
                        Attr.style("align-items", "center"),
                        Attr.style("justify-content", "space-between"),
                        Attr.style("gap", "12px"),
                        Attr.style("margin-bottom", "14px"),
                        Attr.style("padding", "10px 14px"),
                        Attr.style("border-left", "4px solid var(--warning-500)"),
                        Attr.style("background", "#fffbeb"),
                    ],
                    [
                        Html.div(
                            [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap")],
                            [
                                Html.span([Attr.class("pill pill-warning")], [Html.text("DEV MFE OVERRIDE")]),
                                Html.span(
                                    [Attr.class("mono"), Attr.style("font-size", "12px")],
                                    [
                                        Html.text("slice="),
                                        Html.strong([], [Html.text(m.override_slice_id)]),
                                        Html.text(" → "),
                                        Html.code([], [Html.text(m.override_manifest_url)]),
                                    ],
                                ),
                            ],
                        ),
                        Html.a([Attr.class("btn btn-sm"), Attr.href(m.override_clear_href)], [Html.text("Clear Override")]),
                    ],
                )
            }

        initials_pill =
            if m.user_initials == "" {
                Html.none({})
            } else {
                Html.a(
                    [Attr.href(m.profile_href), Attr.class("pill mono portico-identity-link"), Attr.title("Unique user initials (${m.user_initials}) · Open Profile")],
                    [Html.text(m.user_initials)],
                )
            }

        Html.to_html(
            Html.fragment([
                Html.div(
                    [Attr.class("portico-header-strip")],
                    [
                        Html.nav(
                            [Attr.class("portico-breadcrumbs"), Attr.aria_label("Breadcrumb")],
                            [
                                Html.button([Attr.type_("button"), Attr.id("portico-bc-group-btn"), Attr.class("portico-bc-trigger"), Attr.attr("popovertarget", "portico-bc-group-popover")], [Html.text("${m.breadcrumb_group} ▾")]),
                                Html.div([Attr.id("portico-bc-group-popover"), Attr.attr("popover", "auto"), Attr.class("portico-popover portico-bc-popover"), Attr.aria_label("Sibling Routes")], sibling_nodes),
                                Html.span([], [Html.text("/")]),
                                Html.span([Attr.class("bc-current")], [Html.text(m.breadcrumb_page)]),
                                dyn_bc,
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-identity-strip")],
                            [
                                Html.span([Attr.id("portico-presence-pill"), Attr.class("pill mono"), Attr.hidden(True), Attr.title("Active co-viewers on this screen")], [Html.text("1 viewing")]),
                                Html.span([Attr.id("portico-tenant-badge"), Attr.class("pill pill-warning mono"), Attr.hidden(True)], [Html.text("PRODUCTION")]),
                                Html.button([Attr.id("portico-offline-pill"), Attr.type_("button"), Attr.class("portico-offline-pill"), Attr.hidden(True), Attr.title("Click to replay queued offline mutations")], [Html.text("Offline · 0 queued")]),
                                Html.a([Attr.href(m.profile_href), Attr.class("pill pill-accent portico-identity-link"), Attr.title("Open User Profile & Preferences")], [Html.text(m.display_name)]),
                                initials_pill,
                                Html.span([Attr.class("pill pill-primary")], [Html.text(m.role_badge)]),
                                cookie_pill,
                                obo_pill,
                            ],
                        ),
                    ],
                ),
                override_banner,
            ])
        )
    }

    render_shell_overlays_html : ShellOverlaysModel -> Str
    render_shell_overlays_html = |m| {
        tenant_btns =
            m.tenant_buttons
            |> List.map(|tb| Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-tenant", tb.tenant_id)], [Html.text(tb.label)]))
        dev_harness_pref_btn =
            if m.can_use_dev_harness {
                Html.button([Attr.id("btn-dev-harness-toggle"), Attr.type_("button"), Attr.class("btn btn-sm"), Attr.title("Open Portico Dev Harness Drawer (Ctrl+Shift+D)")], [Html.text("Dev Harness (Ctrl+Shift+D)")])
            } else {
                Html.none({})
            }
        dev_harness_drawer =
            if m.can_use_dev_harness {
                Html.aside(
                    [Attr.id("portico-dev-harness"), Attr.class("portico-dev-drawer"), Attr.hidden(True), Attr.aria_label("Portico Dev Harness Drawer")],
                    [
                        Html.div(
                            [Attr.class("portico-drawer-header")],
                            [
                                Html.div([], [Html.div([Attr.class("pill pill-primary mono")], [Html.text("DEV HARNESS · CTRL+SHIFT+D")]), Html.h3([Attr.style("margin", "6px 0 0"), Attr.style("font-size", "15px")], [Html.text("Diagnostics, Fault Drills & Capability Override")])]),
                                Html.button([Attr.id("portico-dev-harness-close"), Attr.type_("button"), Attr.class("portico-slot-btn")], [Html.text("Close")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-dev-drawer-body")],
                            [
                                Html.section(
                                    [Attr.class("w-card w-stack"), Attr.style("padding", "12px")],
                                    [
                                        Html.strong([Attr.style("font-size", "13px")], [Html.text("0. Dev Context Diagnostics")]),
                                        Html.label(
                                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "8px"), Attr.style("cursor", "pointer"), Attr.style("font-size", "12px")],
                                            [
                                                Html.input([Attr.type_("checkbox"), Attr.id("dev-toggle-portal-ui-debug"), if m.portal_ui_debug { Attr.attr("checked", "checked") } else { Attr.none({}) }], []),
                                                Html.span([], [Html.strong([Attr.class("mono")], [Html.text("PORTAL_UI_DEBUG")]), Html.text(" — Show implementation details (AG Grid, Arrow IPC, CodeMirror, ROC-WC, DataFusion)")]),
                                            ],
                                        ),
                                        Html.label(
                                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "8px"), Attr.style("cursor", "pointer"), Attr.style("font-size", "12px")],
                                            [
                                                Html.input([Attr.type_("checkbox"), Attr.id("dev-toggle-ui-demo-guide"), if m.show_demo_guide { Attr.attr("checked", "checked") } else { Attr.none({}) }], []),
                                                Html.span([], [Html.strong([Attr.class("mono")], [Html.text("ui.demo_guide")]), Html.text(" — Show Guided Demo Scenarios & Stakeholder Feedback drawer in the top bar")]),
                                            ],
                                        ),
                                        Html.label(
                                            [Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "8px"), Attr.style("cursor", "pointer"), Attr.style("font-size", "12px")],
                                            [
                                                Html.input([Attr.type_("checkbox"), Attr.id("dev-toggle-diagnostics")], []),
                                                Html.span([], [Html.text("Show dev-only diagnostic badges (e.g. store: in-memory)")]),
                                            ],
                                        ),
                                        Html.p([Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "11px")], [Html.text("Disabled by default. Visible and changeable only by Portal Engineers (Action::ToggleDevDiagnostics on portico.dev_harness).")]),
                                    ],
                                ),
                                Html.section(
                                    [Attr.class("w-card w-stack"), Attr.style("padding", "12px")],
                                    [
                                        Html.div([Attr.class("w-row")], [Html.strong([Attr.style("font-size", "13px")], [Html.text("1. Mounted Portlet Fault Drills")]), Html.button([Attr.id("dev-refresh-slots"), Attr.type_("button"), Attr.class("btn btn-sm")], [Html.text("Scan Slots")])]),
                                        Html.div([Attr.id("dev-slot-list"), Attr.class("w-stack"), Attr.style("gap", "8px")], [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Scanning mounted portlets…")])]),
                                    ],
                                ),
                                Html.section(
                                    [Attr.class("w-card w-stack"), Attr.style("padding", "12px")],
                                    [
                                        Html.div([Attr.class("w-row")], [Html.strong([Attr.style("font-size", "13px")], [Html.text("2. Live PorticoEvent / PorticoCmd Bus Tap")]), Html.button([Attr.id("dev-bus-clear"), Attr.type_("button"), Attr.class("btn btn-sm")], [Html.text("Clear Log")])]),
                                        Html.form(
                                            [Attr.id("dev-bus-form"), Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                            [
                                                Html.input([Attr.id("dev-bus-symbol"), Attr.type_("text"), Attr.class("input mono"), Attr.value(m.dev_default_sym), Attr.placeholder("symbol / key"), Attr.style("height", "28px"), Attr.style("width", "110px"), Attr.style("font-size", "12px")], []),
                                                Html.select([Attr.id("dev-bus-channel"), Attr.class("input mono"), Attr.style("height", "28px"), Attr.style("font-size", "12px")], [Html.option([Attr.value("default")], [Html.text("ch:default")]), Html.option([Attr.value("alpha")], [Html.text("ch:alpha")]), Html.option([Attr.value("beta")], [Html.text("ch:beta")])]),
                                                Html.button([Attr.type_("submit"), Attr.id("dev-bus-fire"), Attr.class("btn btn-sm btn-primary"), Attr.style("height", "28px")], [Html.text("Emit symbol_selected")]),
                                            ],
                                        ),
                                        Html.div([Attr.id("dev-bus-log"), Attr.class("portico-dev-log mono")], [Html.text("Waiting for portico.event.v1.* bus traffic…")]),
                                    ],
                                ),
                                Html.section(
                                    [Attr.class("w-card w-stack"), Attr.style("padding", "12px")],
                                    [
                                        Html.strong([Attr.style("font-size", "13px")], [Html.text("3. Local Capability Override ("), Html.code([], [Html.text("?mfe-override=")]), Html.text(")")]),
                                        Html.p([Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "11px")], [Html.text("Point any capability manifest at a local loopback dev server (127.0.0.1 / localhost only).")]),
                                        Html.form(
                                            [Attr.id("dev-override-form"), Attr.class("w-stack"), Attr.style("gap", "6px")],
                                            [
                                                Html.div(
                                                    [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                                    [
                                                        Html.input([Attr.id("dev-override-slice"), Attr.type_("text"), Attr.class("input mono"), Attr.placeholder("slice_id"), Attr.value(m.dev_default_slice), Attr.style("height", "28px"), Attr.style("width", "110px"), Attr.style("font-size", "12px")], []),
                                                        Html.input([Attr.id("dev-override-url"), Attr.type_("text"), Attr.class("input mono"), Attr.placeholder("http://127.0.0.1:4010/portico-slice.json"), Attr.style("height", "28px"), Attr.style("flex", "1"), Attr.style("font-size", "11px")], []),
                                                    ],
                                                ),
                                                Html.div(
                                                    [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                                    [
                                                        Html.button([Attr.type_("submit"), Attr.id("dev-override-apply"), Attr.class("btn btn-sm btn-primary")], [Html.text("Apply Override")]),
                                                        Html.button([Attr.type_("button"), Attr.id("dev-override-clear"), Attr.class("btn btn-sm")], [Html.text("Clear Override")]),
                                                    ],
                                                ),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.section(
                                    [Attr.class("w-card w-stack"), Attr.style("padding", "12px")],
                                    [
                                        Html.strong([Attr.style("font-size", "13px")], [Html.text("4. Offline Mutation Queue Drill")]),
                                        Html.p([Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "11px")], [Html.text("Enqueue a mutation locally and replay FIFO on reconnect.")]),
                                        Html.div([Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")], [Html.button([Attr.type_("button"), Attr.id("dev-offline-enqueue"), Attr.class("btn btn-sm")], [Html.text("Queue Offline Pref Sync")]), Html.button([Attr.type_("button"), Attr.id("dev-offline-flush"), Attr.class("btn btn-sm btn-primary")], [Html.text("Replay Queue Now")])]),
                                    ],
                                ),
                            ],
                        ),
                    ],
                )
            } else {
                Html.none({})
            }
        demo_guide_drawer =
            if m.show_demo_guide {
                Html.aside(
                    [
                        Attr.id("portico-demo-guide-drawer"),
                        Attr.class("portico-copilot-drawer portico-demo-guide-drawer"),
                        Attr.data("feature-flag", "ui.demo_guide"),
                        Attr.hidden(True),
                        Attr.aria_label("Guided Demo Scenarios"),
                    ],
                    [
                        Html.div(
                            [Attr.class("portico-drawer-header")],
                            [
                                Html.div(
                                    [],
                                    [
                                        Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Guided Demo")]),
                                        Html.div([Attr.style("font-size", "11px"), Attr.style("opacity", "0.85"), Attr.style("margin-top", "2px")], [Html.text("Guided User Journeys & Stakeholder Feedback")]),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("w-inline"), Attr.style("gap", "6px")],
                                    [
                                        Html.button([Attr.type_("button"), Attr.id("btn-demo-guide-reset"), Attr.class("btn btn-sm")], [Html.text("Reset")]),
                                        Html.button([Attr.type_("button"), Attr.id("btn-demo-guide-close"), Attr.class("btn btn-sm")], [Html.text("Close")]),
                                    ],
                                ),
                            ],
                        ),
                        Html.div(
                            [Attr.id("portico-demo-act-tabs"), Attr.class("portico-demo-act-tabs"), Attr.role("tablist"), Attr.aria_label("Demo Acts")],
                            [],
                        ),
                        Html.div(
                            [Attr.class("portico-demo-guide-body")],
                            [
                                Html.div([Attr.id("portico-demo-act-summary"), Attr.class("portico-demo-act-summary")], []),
                                Html.div([Attr.id("portico-demo-step-list"), Attr.class("w-stack"), Attr.style("gap", "8px")], [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px")], [Html.text("Loading guided scenarios…")])]),
                                Html.section(
                                    [Attr.class("w-card w-stack"), Attr.style("padding", "11px"), Attr.style("gap", "8px"), Attr.style("margin-top", "10px")],
                                    [
                                        Html.div(
                                            [Attr.class("w-row")],
                                            [
                                                Html.strong([Attr.style("font-size", "12.5px")], [Html.text("Capture Audience Feedback")]),
                                                Html.span([Attr.id("portico-demo-feedback-count"), Attr.class("pill mono"), Attr.style("font-size", "10px")], [Html.text("0 notes")]),
                                            ],
                                        ),
                                        Html.p([Attr.id("portico-demo-feedback-prompt"), Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "11.5px")], [Html.text("Record stakeholder reactions, toil points, and missing capabilities for this act.")]),
                                        Html.form(
                                            [Attr.id("portico-demo-feedback-form"), Attr.class("w-stack"), Attr.style("gap", "6px")],
                                            [
                                                Html.div(
                                                    [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                                                    [
                                                        Html.select(
                                                            [Attr.id("portico-demo-fb-rating"), Attr.class("input"), Attr.aria_label("Feedback rating"), Attr.style("height", "28px"), Attr.style("font-size", "12px"), Attr.style("flex", "1")],
                                                            [
                                                                Html.option([Attr.value("smooth")], [Html.text("Low Toil / Smooth")]),
                                                                Html.option([Attr.value("needs_polish")], [Html.text("Needs Polish")]),
                                                                Html.option([Attr.value("high_friction")], [Html.text("High Friction")]),
                                                            ],
                                                        ),
                                                        Html.input([Attr.id("portico-demo-fb-reviewer"), Attr.type_("text"), Attr.class("input"), Attr.placeholder("Name / Role (optional)"), Attr.style("height", "28px"), Attr.style("font-size", "12px"), Attr.style("flex", "1")], []),
                                                    ],
                                                ),
                                                Html.node("textarea", [Attr.id("portico-demo-fb-comment"), Attr.class("input"), Attr.attr("rows", "2"), Attr.placeholder("What worked well or felt like unnecessary toil?"), Attr.style("font-size", "12px"), Attr.style("min-height", "54px"), Attr.style("resize", "vertical")], []),
                                                Html.div(
                                                    [Attr.class("w-row")],
                                                    [
                                                        Html.button([Attr.type_("submit"), Attr.id("btn-demo-fb-submit"), Attr.class("btn btn-sm btn-primary")], [Html.text("Save Feedback")]),
                                                        Html.button([Attr.type_("button"), Attr.id("btn-demo-fb-export"), Attr.class("btn btn-sm")], [Html.text("Export JSON")]),
                                                    ],
                                                ),
                                            ],
                                        ),
                                        Html.node(
                                            "details",
                                            [Attr.id("portico-demo-fb-details"), Attr.class("portico-disclosure")],
                                            [
                                                Html.node("summary", [Attr.style("font-size", "11.5px"), Attr.style("cursor", "pointer")], [Html.text("Collected Feedback Notes")]),
                                                Html.div([Attr.id("portico-demo-feedback-list"), Attr.class("w-stack"), Attr.style("gap", "6px"), Attr.style("margin-top", "8px")], [Html.div([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text("No feedback captured yet.")])]),
                                            ],
                                        ),
                                    ],
                                ),
                            ],
                        ),
                    ],
                )
            } else {
                Html.none({})
            }
        Html.to_html(
            Html.fragment([
                demo_guide_drawer,
                Html.div(
                    [Attr.id("portico-prefs-popover"), Attr.attr("popover", "auto"), Attr.class("portico-popover portico-popover-fixed-right"), Attr.aria_label("User Preferences")],
                    [
                        Html.div(
                            [Attr.class("w-stack"), Attr.style("gap", "10px")],
                            [
                                Html.div([Attr.class("w-row")], [Html.strong([Attr.style("font-size", "13.5px")], [Html.text("Display & Shell Preferences")]), Html.button([Attr.type_("button"), Attr.id("btn-prefs-reset"), Attr.class("btn btn-sm")], [Html.text("Reset")])]),
                                Html.div(
                                    [Attr.class("w-stack"), Attr.style("gap", "5px")],
                                    [
                                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("letter-spacing", "0.06em")], [Html.text("Theme")]),
                                        Html.div(
                                            [Attr.class("portico-segmented")],
                                            [
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-theme", "system")], [Html.text("System")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-theme", "light")], [Html.text("Light")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-theme", "dark")], [Html.text("Dark")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-theme", "high-contrast")], [Html.text("High Contrast")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("w-stack"), Attr.style("gap", "5px")],
                                    [
                                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("letter-spacing", "0.06em")], [Html.text("Information Density")]),
                                        Html.div(
                                            [Attr.class("portico-segmented portico-segmented-3")],
                                            [
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-density", "compact")], [Html.text("Compact")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-density", "comfortable")], [Html.text("Comfort")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-density", "spacious")], [Html.text("Spacious")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("w-stack"), Attr.style("gap", "5px")],
                                    [
                                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("letter-spacing", "0.06em")], [Html.text("Environment / Tenant Brand")]),
                                        Html.div([Attr.class("portico-segmented portico-segmented-3")], tenant_btns),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("w-stack"), Attr.style("gap", "5px")],
                                    [
                                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("letter-spacing", "0.06em")], [Html.text("Locale & Direction (i18n / RTL)")]),
                                        Html.div(
                                            [Attr.class("portico-segmented")],
                                            [
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-locale", "en-US")], [Html.text("EN")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-locale", "de-DE")], [Html.text("DE")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-locale", "ja-JP")], [Html.text("JA")]),
                                                Html.button([Attr.type_("button"), Attr.class("portico-seg-btn"), Attr.data("pref-locale", "ar-SA")], [Html.text("AR (RTL)")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class("w-row"), Attr.style("padding-top", "6px"), Attr.style("border-top", "1px solid var(--border-subtle)"), Attr.style("font-size", "12px")],
                                    [
                                        Html.label([Attr.style("display", "inline-flex"), Attr.style("align-items", "center"), Attr.style("gap", "6px"), Attr.style("cursor", "pointer")], [Html.input([Attr.type_("checkbox"), Attr.id("pref-rail-collapsed")], []), Html.span([], [Html.text("Collapse left rail to icons")])]),
                                        Html.span(
                                            [Attr.id("prefs-sync-status"), Attr.class("text-muted mono"), Attr.style("font-size", "10.5px")],
                                            [
                                                Html.span([Attr.class("portico-ui-clean-only")], [Html.text("Synced")]),
                                                Html.span([Attr.class("portico-ui-debug")], [Html.text("Valkey synced")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.div(
                                    [Attr.class(if m.can_use_dev_harness { "w-stack" } else { "w-stack portico-ui-debug" }), Attr.style("gap", "6px"), Attr.style("padding-top", "8px"), Attr.style("border-top", "1px solid var(--border-subtle)")],
                                    [
                                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11px"), Attr.style("text-transform", "uppercase"), Attr.style("letter-spacing", "0.06em")], [Html.text("Session & Developer Tools")]),
                                        Html.div(
                                            [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                                            [
                                                Html.button([Attr.id("jwt-mode-toggle"), Attr.type_("button"), Attr.class("btn btn-sm portico-ui-debug"), Attr.data("jwt-active", "false"), Attr.title("Toggle live Authorization: Bearer JWT authentication")], [Html.text("JWT: Dev")]),
                                                dev_harness_pref_btn,
                                            ],
                                        ),
                                    ],
                                ),
                            ],
                        ),
                    ],
                ),
                Html.div(
                    [Attr.id("portico-notif-popover"), Attr.attr("popover", "auto"), Attr.class("portico-popover portico-popover-fixed-right"), Attr.aria_label("Unified Notification Center")],
                    [
                        Html.div([Attr.class("w-row")], [Html.strong([Attr.style("font-size", "13.5px")], [Html.text("Unified Notification Center")]), Html.button([Attr.type_("button"), Attr.id("btn-notif-mark-all"), Attr.class("btn btn-sm")], [Html.text("Mark all read")])]),
                        Html.div(
                            [Attr.class("portico-notif-tabs")],
                            [
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm btn-primary"), Attr.data("notif-tab", "all")], [Html.text("All")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("notif-tab", "mentions")], [Html.text("@Mentions")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("notif-tab", "questions")], [Html.text("Q&A")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("notif-tab", "approvals")], [Html.text("Approvals")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("notif-tab", "policy_sod")], [Html.text("Policy SoD")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("notif-tab", "resilience")], [Html.text("Resilience")]),
                            ],
                        ),
                        Html.div([Attr.id("portico-notif-list"), Attr.class("portico-notif-list")], [Html.div([Attr.class("text-muted"), Attr.style("font-size", "12px"), Attr.style("padding", "8px 2px")], [Html.text("Loading portal notifications…")])]),
                    ],
                ),
                Html.aside(
                    [Attr.id("portico-copilot-drawer"), Attr.class("portico-copilot-drawer"), Attr.hidden(True), Attr.aria_label("Envoy AI Agent Drawer")],
                    [
                        Html.div(
                            [Attr.class("portico-drawer-header")],
                            [
                                Html.div([], [Html.h3([Attr.style("margin", "0"), Attr.style("font-size", "15px")], [Html.text("Envoy")]), Html.div([Attr.style("font-size", "11px"), Attr.style("opacity", "0.85"), Attr.style("margin-top", "2px")], [Html.text("Governed AI Assistant"), Html.span([Attr.class("portico-ui-debug")], [Html.text(" · ANTHROPIC + MCP OBO")])])]),
                                Html.div(
                                    [Attr.class("portico-copilot-header-actions")],
                                    [
                                        Html.a([Attr.class("portico-slot-btn portico-ui-debug"), Attr.href("/agents?tab=mandates&principal=${m.principal_slug}"), Attr.title("Manage 24×7 autonomous mandates & inspect traces"), Attr.style("text-decoration", "none")], [Html.text("24×7 & Traces")]),
                                        Html.button([Attr.id("portico-copilot-clear-btn"), Attr.type_("button"), Attr.class("portico-slot-btn portico-copilot-clear-btn"), Attr.title("Clear persisted conversation history")], [Html.text("Clear")]),
                                        Html.button([Attr.id("portico-copilot-close"), Attr.type_("button"), Attr.class("portico-slot-btn")], [Html.text("Close")]),
                                    ],
                                ),
                            ],
                        ),
                        Html.div(
                            [
                                Attr.class("portico-ui-debug"),
                                Attr.style("padding", "10px 14px"),
                                Attr.style("border-bottom", "1px solid var(--border-subtle)"),
                                Attr.style("background", "var(--bg-subtle)"),
                                Attr.style("display", "flex"),
                                Attr.style("flex-wrap", "wrap"),
                                Attr.style("gap", "6px"),
                                Attr.style("align-items", "center"),
                                Attr.style("font-size", "11px"),
                            ],
                            [
                                Html.span([Attr.class("pill mono"), Attr.id("copilot-ctx-route")], [Html.text("route: ${m.active_path}")]),
                                Html.span([Attr.class("pill mono"), Attr.id("copilot-ctx-principal")], [Html.text("caller: ${m.principal_slug}")]),
                                Html.span([Attr.class("pill pill-accent mono"), Attr.id("copilot-ctx-symbol")], [Html.text("symbol: ALL")]),
                                Html.span([Attr.class("pill pill-info mono"), Attr.id("envoy-provider-badge")], [Html.text("Anthropic · Ready")]),
                            ],
                        ),
                        Html.div(
                            [Attr.style("padding", "8px 14px"), Attr.style("border-bottom", "1px solid var(--border-subtle)"), Attr.style("display", "flex"), Attr.style("flex-wrap", "wrap"), Attr.style("gap", "6px")],
                            [
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("copilot-prompt", "workflow-tasks")], [Html.text("My Workflow Tasks")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("copilot-prompt", "summarize")], [Html.text("Summarize Screen")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm"), Attr.data("copilot-prompt", "query-symbol")], [Html.text("Query Active Entity")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm portico-ui-debug"), Attr.data("copilot-prompt", "tools")], [Html.text("My MCP Tools")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm portico-ui-debug"), Attr.data("copilot-prompt", "export-hitl")], [Html.text("Export (HITL Gate)")]),
                                Html.button([Attr.type_("button"), Attr.class("btn btn-sm portico-ui-debug"), Attr.data("copilot-prompt", "chat-context")], [Html.text("Trace / Inspect Context")]),
                            ],
                        ),
                        Html.div(
                            [Attr.id("portico-copilot-messages"), Attr.class("portico-copilot-messages")],
                            [
                                Html.div(
                                    [Attr.class("portico-copilot-msg"), Attr.data("copilot-welcome", "true")],
                                    [
                                        Html.div([], [Html.strong([], [Html.text("Envoy")]), Html.text(" is ready to help under your active permissions"), Html.span([Attr.class("portico-ui-debug")], [Html.text(" ("), Html.code([], [Html.text("POST /api/agent/chat/stream")]), Html.text(" · "), Html.code([], [Html.text("POST /api/mcp")]), Html.text(")")]), Html.text(".")]),
                                        Html.div([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [Html.text("Ask about catalog datasets, business definitions, lineage, data quality, workflows, or analytics. Actions that modify data will always ask for your approval first.")]),
                                    ],
                                ),
                            ],
                        ),
                        Html.form(
                            [Attr.id("portico-copilot-form"), Attr.class("portico-copilot-composer")],
                            [
                                Html.input([Attr.id("portico-copilot-input"), Attr.type_("text"), Attr.class("input"), Attr.placeholder("Ask Envoy across catalog, lineage, workflows, SQL, and data…"), Attr.style("flex", "1"), Attr.style("height", "32px"), Attr.style("font-size", "12.5px")], []),
                                Html.button([Attr.type_("submit"), Attr.id("portico-copilot-send"), Attr.class("btn btn-sm btn-primary"), Attr.style("height", "32px")], [Html.text("Send")]),
                            ],
                        ),
                    ],
                ),
                Html.div([Attr.id("portico-zoom-backdrop"), Attr.class("portico-zoom-backdrop"), Attr.hidden(True)], []),
                Html.div([Attr.id("portico-drawer-backdrop"), Attr.class("portico-drawer-backdrop"), Attr.hidden(True)], []),
                Html.aside(
                    [Attr.id("portico-quick-peek"), Attr.class("portico-drawer"), Attr.hidden(True), Attr.aria_label("Quick-Peek Drawer")],
                    [
                        Html.div(
                            [Attr.class("portico-drawer-header")],
                            [
                                Html.div([], [Html.div([Attr.id("portico-drawer-type"), Attr.class("pill pill-primary")], [Html.text("QUICK PEEK")]), Html.h3([Attr.id("portico-drawer-title"), Attr.style("margin", "6px 0 0"), Attr.style("font-size", "15px")], [])]),
                                Html.button([Attr.id("portico-drawer-close"), Attr.class("portico-slot-btn")], [Html.text("Close")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-drawer-body")],
                            [
                                Html.p([Attr.id("portico-drawer-summary"), Attr.style("margin", "0"), Attr.style("font-size", "13px"), Attr.style("color", "var(--fg-2)")], []),
                                Html.div([Attr.id("portico-drawer-meta"), Attr.class("w-card")], []),
                                Html.div(
                                    [Attr.class("w-inline"), Attr.style("flex-wrap", "wrap")],
                                    [
                                        Html.a([Attr.id("portico-drawer-deeplink"), Attr.class("btn btn-primary"), Attr.href(m.home_href)], [Html.text("Open Full Screen")]),
                                        Html.button([Attr.id("portico-drawer-pin"), Attr.class("btn"), Attr.type_("button")], [Html.text("Pin to Workspace")]),
                                        Html.button([Attr.id("portico-drawer-close-2"), Attr.class("btn"), Attr.type_("button")], [Html.text("Dismiss")]),
                                    ],
                                ),
                            ],
                        ),
                    ],
                ),
                dev_harness_drawer,
                Html.node(
                    "dialog",
                    [Attr.id("portico-workflow-drawer"), Attr.class("portico-workflow-drawer"), Attr.attr("aria-labelledby", "portico-wf-drawer-title")],
                    [
                        Html.div(
                            [Attr.class("portico-workflow-drawer-shell")],
                            [
                                Html.header(
                                    [Attr.class("portico-workflow-drawer-header")],
                                    [
                                        Html.div(
                                            [Attr.class("portico-workflow-drawer-head-main")],
                                            [
                                                Html.div([Attr.id("portico-wf-drawer-badges"), Attr.class("portico-workflow-drawer-badges")], []),
                                                Html.h2([Attr.id("portico-wf-drawer-title"), Attr.class("portico-workflow-drawer-title")], [Html.text("Workflow Task")]),
                                                Html.p([Attr.id("portico-wf-drawer-subtitle"), Attr.class("portico-workflow-drawer-subtitle")], []),
                                            ],
                                        ),
                                        Html.div(
                                            [Attr.class("portico-workflow-drawer-head-actions")],
                                            [
                                                Html.a([Attr.id("portico-wf-drawer-instance-link"), Attr.class("btn btn-sm"), Attr.hidden(True)], [Html.text("View Instance")]),
                                                Html.button([Attr.type_("button"), Attr.id("portico-wf-drawer-close"), Attr.class("portico-slot-btn"), Attr.data("wf-drawer-close", "true"), Attr.aria_label("Close workflow drawer")], [Html.text("Close")]),
                                            ],
                                        ),
                                    ],
                                ),
                                Html.div([Attr.id("portico-wf-drawer-status"), Attr.class("portico-sr-live"), Attr.role("status"), Attr.attr("aria-live", "polite")], []),
                                Html.div([Attr.id("portico-wf-drawer-body"), Attr.class("portico-workflow-drawer-body")], []),
                            ],
                        ),
                    ],
                ),
                Html.node(
                    "dialog",
                    [Attr.id("portico-shortcuts-dialog"), Attr.class("portico-modal-dialog"), Attr.attr("aria-labelledby", "portico-shortcuts-title")],
                    [
                        Html.div(
                            [Attr.class("w-row"), Attr.style("margin-bottom", "10px")],
                            [
                                Html.div([], [Html.div([Attr.class("pill pill-primary mono"), Attr.style("font-size", "10px")], [Html.text("KEYBOARD PARITY")]), Html.h3([Attr.id("portico-shortcuts-title"), Attr.style("margin", "5px 0 0"), Attr.style("font-size", "15px")], [Html.text("Portal Keyboard Shortcuts")])]),
                                Html.button([Attr.type_("button"), Attr.id("btn-shortcuts-close"), Attr.class("btn btn-sm"), Attr.attr("autofocus", "true")], [Html.text("Close")]),
                            ],
                        ),
                        Html.div(
                            [Attr.class("portico-shortcuts-grid")],
                            [
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Global Federated Search")]), Html.node("kbd", [], [Html.text("⌘K / Ctrl+K")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Collapse / Expand Sidebar")]), Html.node("kbd", [], [Html.text("⌘B / [")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Focus / Zen Mode")]), Html.node("kbd", [], [Html.text("Shift+Z")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Envoy AI Agent Drawer")]), Html.node("kbd", [], [Html.text("Ctrl+Shift+K")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Dev Harness Drawer")]), Html.node("kbd", [], [Html.text("Ctrl+Shift+D")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Keyboard Shortcuts Help")]), Html.node("kbd", [], [Html.text("?")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Resize Focused Split Pane")]), Html.node("kbd", [], [Html.text("← / →")])]),
                                Html.div([Attr.class("portico-shortcut-row")], [Html.span([], [Html.text("Dismiss Drawer / Zoom / Modal")]), Html.node("kbd", [], [Html.text("Esc")])]),
                            ],
                        ),
                    ],
                ),
                Html.node(
                    "dialog",
                    [Attr.id("portico-mobile-nav-dialog"), Attr.class("portico-mobile-nav-dialog"), Attr.aria_label("Mobile Navigation")],
                    [
                        Html.div([Attr.class("portico-mobile-nav-header")], [Html.strong([], [Html.text("${m.brand_name} Navigation")]), Html.button([Attr.type_("button"), Attr.id("btn-mobile-nav-close"), Attr.class("btn btn-sm"), Attr.attr("autofocus", "true")], [Html.text("Close")])]),
                        Html.nav([Attr.class("portico-mobile-nav-body"), Attr.aria_label("Mobile Navigation")], render_nav_groups(m.nav_groups)),
                    ],
                ),
                Html.div([Attr.id("portico-toast"), Attr.class("portico-toast"), Attr.hidden(True), Attr.role("status"), Attr.attr("aria-live", "polite"), Attr.attr("aria-atomic", "true")], []),
            ])
        )
    }
    FeatureDisabledModel : {
        flag_key : Str,
        reason : Str,
        tenant_id : Str,
        principal_slug : Str,
        home_href : Str,
        ops_href : Str,
        show_ops_cta : Bool,
    }

    KnownRouteItem : {
        slice_id : Str,
        pattern : Str,
        href : Str,
    }

    RouteNotFoundModel : {
        path : Str,
        known_routes : List(KnownRouteItem),
    }

    SliceDeniedModel : {
        slice_id : Str,
        code : Str,
        reason : Str,
    }

    PersonaRestrictedModel : {
        requested : Str,
        reason : Str,
        principal_slug : Str,
    }

    WorkflowNotFoundModel : {
        instance_id : Str,
        principal_slug : Str,
    }

    ManifestEmptyCardModel : {
        title : Str,
        slice_id : Str,
        pattern : Str,
    }

    render_feature_disabled_card_html : FeatureDisabledModel -> Str
    render_feature_disabled_card_html = |m| {
        ops_btn =
            if m.show_ops_cta {
                Html.a([Attr.class("btn btn-sm"), Attr.href(m.ops_href)], [Html.text("Manage Feature Flags in Ops")])
            } else {
                Html.none({})
            }
        Html.to_html(
            Html.section(
                [
                    Attr.class("portico-card w-stack"),
                    Attr.data("screen", "feature-disabled"),
                    Attr.data("disabled-flag", m.flag_key),
                    Attr.data("feature-disabled-roc-ssr", "true"),
                    Attr.style("gap", "10px"),
                    Attr.style("max-width", "680px"),
                ],
                [
                    Html.div(
                        [Attr.class("w-inline"), Attr.style("gap", "6px"), Attr.style("flex-wrap", "wrap")],
                        [
                            Html.span([Attr.class("pill pill-warning mono")], [Html.text("FEATURE DISABLED")]),
                            Html.span([Attr.class("pill mono")], [Html.text(m.flag_key)]),
                            Html.span([Attr.class("pill mono")], [Html.text(m.reason)]),
                        ],
                    ),
                    Html.h1([Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("This view is currently unavailable for your session")]),
                    Html.p(
                        [Attr.class("text-muted"), Attr.style("margin", "0"), Attr.style("font-size", "13px")],
                        [
                            Html.text("Feature flag "),
                            Html.code([], [Html.text(m.flag_key)]),
                            Html.text(" evaluated to "),
                            Html.strong([], [Html.text("OFF")]),
                            Html.text(" for tenant "),
                            Html.code([], [Html.text(m.tenant_id)]),
                            Html.text(" (principal "),
                            Html.code([], [Html.text(m.principal_slug)]),
                            Html.text(")."),
                        ],
                    ),
                    Html.div(
                        [Attr.class("w-inline"), Attr.style("gap", "8px"), Attr.style("flex-wrap", "wrap")],
                        [
                            Html.a([Attr.class("btn btn-sm btn-primary"), Attr.href(m.home_href)], [Html.text("Back to Home")]),
                            ops_btn,
                        ],
                    ),
                ],
            )
        )
    }

    render_not_found_card_html : RouteNotFoundModel -> Str
    render_not_found_card_html = |m| {
        route_items =
            m.known_routes
            |> List.map(|r|
                Html.li(
                    [],
                    [
                        Html.a([Attr.href(r.href)], [Html.code([], [Html.text(r.pattern)])]),
                        Html.text(" "),
                        Html.span([Attr.class("text-muted")], [Html.text("(${r.slice_id})")]),
                    ],
                )
            )
        Html.to_html(
            Html.section(
                [Attr.class("portico-grid"), Attr.data("screen", "not-found"), Attr.data("not-found-roc-ssr", "true")],
                [
                    Html.div(
                        [Attr.class("portico-card w-stack"), Attr.style("grid-column", "span 12")],
                        [
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.span([Attr.class("pill pill-danger")], [Html.text("404 NOT FOUND")]),
                                    Html.span([Attr.class("pill mono")], [Html.text(m.path)]),
                                ],
                            ),
                            Html.h3([Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("No capability is registered for route "), Html.code([], [Html.text(m.path)])]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "0")], [Html.text("Available portal routes:")]),
                            Html.ul([Attr.style("margin", "0"), Attr.style("padding-left", "18px"), Attr.style("line-height", "1.8")], route_items),
                        ],
                    ),
                ],
            )
        )
    }

    render_slice_denied_html : SliceDeniedModel -> Str
    render_slice_denied_html = |m| {
        cls = if m.code == "ERR_DELEGATION_REVOKED" { "portico-restricted is-revoked" } else { "portico-restricted" }
        Html.to_html(
            Html.div(
                [Attr.class(cls), Attr.data("slice-denied", m.code), Attr.data("slice-id", m.slice_id)],
                [
                    Html.div(
                        [Attr.class("w-inline")],
                        [
                            Html.span([Attr.class("pill pill-danger")], [Html.text(m.code)]),
                            Html.span([Attr.class("pill mono")], [Html.text("/mfe/${m.slice_id}")]),
                        ],
                    ),
                    Html.h4([Attr.class("portico-restricted-title")], [Html.text("Feature Access Restricted / Revoked")]),
                    Html.p([Attr.class("portico-restricted-reason")], [Html.text(m.reason)]),
                ],
            )
        )
    }

    render_restricted_persona_card_html : PersonaRestrictedModel -> Str
    render_restricted_persona_card_html = |m|
        Html.to_html(
            Html.section(
                [Attr.class("portico-grid"), Attr.data("screen", "persona-restricted")],
                [
                    Html.div(
                        [Attr.class("portico-card w-stack"), Attr.style("grid-column", "span 12"), Attr.style("gap", "10px"), Attr.style("border-inline-start", "4px solid var(--danger-500)")],
                        [
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.span([Attr.class("pill pill-danger")], [Html.text("403 PERSONA RESTRICTED")]),
                                    Html.span([Attr.class("pill mono")], [Html.text("persona: ${m.requested}")]),
                                ],
                            ),
                            Html.h1([Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("Access to persona "), Html.code([], [Html.text(m.requested)]), Html.text(" is restricted")]),
                            Html.p([Attr.class("text-muted"), Attr.style("margin", "0")], [Html.text(m.reason)]),
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.a([Attr.class("btn btn-primary"), Attr.href("/home?principal=${m.principal_slug}")], [Html.text("Return to My Persona Home")]),
                                    Html.a([Attr.class("btn"), Attr.href("/home?principal=${m.principal_slug}&tab=workspace")], [Html.text("Open Home Workspace")]),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        )

    render_workflow_not_found_card_html : WorkflowNotFoundModel -> Str
    render_workflow_not_found_card_html = |m|
        Html.to_html(
            Html.section(
                [Attr.class("portico-grid"), Attr.data("screen", "workflow-not-found")],
                [
                    Html.div(
                        [Attr.class("portico-card w-stack"), Attr.style("grid-column", "span 12"), Attr.style("gap", "10px")],
                        [
                            Html.div(
                                [Attr.class("w-inline")],
                                [
                                    Html.span([Attr.class("pill pill-danger")], [Html.text("404 WORKFLOW NOT FOUND")]),
                                    Html.span([Attr.class("pill mono")], [Html.text(m.instance_id)]),
                                ],
                            ),
                            Html.h1([Attr.class("portico-slot-title"), Attr.style("margin", "0")], [Html.text("Workflow instance "), Html.code([], [Html.text(m.instance_id)]), Html.text(" was not found")]),
                            Html.div([Attr.class("w-inline")], [Html.a([Attr.class("btn btn-primary"), Attr.href("/home?principal=${m.principal_slug}")], [Html.text("Back to Home")])]),
                        ],
                    ),
                ],
            )
        )

    render_manifest_empty_card_html : ManifestEmptyCardModel -> Str
    render_manifest_empty_card_html = |m|
        Html.to_html(
            Html.div(
                [Attr.class("portico-card"), Attr.style("grid-column", "span 12")],
                [
                    Html.h3([Attr.class("portico-slot-title"), Attr.style("margin", "0 0 6px")], [Html.text(m.title)]),
                    Html.p(
                        [Attr.class("text-muted"), Attr.style("margin", "0")],
                        [
                            Html.text("Feature "),
                            Html.code([], [Html.text(m.slice_id)]),
                            Html.text(" declared route "),
                            Html.code([], [Html.text(m.pattern)]),
                            Html.text(" with no widgets yet."),
                        ],
                    ),
                ],
            )
        )

    render_ssr_fallback_card_html : Str, Str -> Str
    render_ssr_fallback_card_html = |slice_id, err|
        Html.to_html(
            Html.div(
                [Attr.class("w-card text-muted"), Attr.data("ssr-fallback", slice_id)],
                [Html.text("${slice_id} upstream warming up (${err}) — click Refresh Fragment once started.")],
            )
        )
}

expect {
    ff_h = ShellViews.render_feature_disabled_card_html({
        flag_key: "slice.sql_workbench",
        reason: "default_disabled",
        tenant_id: "production",
        principal_slug: "alice",
        home_href: "/home?principal=alice",
        ops_href: "/ops?principal=alice",
        show_ops_cta: True,
    })
    den_h = ShellViews.render_slice_denied_html({ slice_id: "markets", code: "ERR_DELEGATION_REVOKED", reason: "Revoked" })
    top_h = ShellViews.render_shell_topbar_html({
        is_impersonating: False,
        display_name: "Alice",
        principal_slug: "alice",
        impersonator: "",
        home_href: "/home?principal=alice",
        brand_name: "Portico Portal",
        brand_logo_src: "",
        brand_subtitle: "Core",
        ops_href: "/ops?principal=alice",
        slice_count: 5,
        total_policies: 42,
        view_as_options: [],
        principal_options: [{ value: "alice", label: "Alice", selected: True }],
        has_delegation: False,
        delegation_id: "",
        obo_revoked: False,
        show_demo_guide: False,
        notification_count: 3,
    })
    top_demo = ShellViews.render_shell_topbar_html({
        is_impersonating: False,
        display_name: "Alice",
        principal_slug: "alice",
        impersonator: "",
        home_href: "/home?principal=alice",
        brand_name: "Portico Portal",
        brand_logo_src: "",
        brand_subtitle: "Core",
        ops_href: "/ops?principal=alice",
        slice_count: 5,
        total_policies: 42,
        view_as_options: [],
        principal_options: [{ value: "alice", label: "Alice", selected: True }],
        has_delegation: False,
        delegation_id: "",
        obo_revoked: False,
        show_demo_guide: True,
        notification_count: 0,
    })
    nav_h = ShellViews.render_shell_sidenav_html({
        groups: [{ name: "Discover", items: [{ nav_id: "home", href: "/home?principal=alice", icon_id: "portico-ic-home", label: "Home", short_badge: "Gov", tooltip: "Home", title: "Home · Gov", is_active: True, badge_text: "2", badge_topic: "portico.event.v1.workflow_updated", is_workflow_count: True }] }],
        composition_mode: "curated",
        total_policies: 42,
        can_use_dev_harness: False,
        profile_href: "/profile?principal=alice",
        is_profile_active: False,
    })
    nav_eng = ShellViews.render_shell_sidenav_html({
        groups: [{ name: "Discover", items: [] }],
        composition_mode: "curated",
        total_policies: 42,
        can_use_dev_harness: True,
        profile_href: "/profile?principal=sam",
        is_profile_active: True,
    })
    ov_denied = ShellViews.render_shell_overlays_html({
        active_path: "/workflows",
        principal_slug: "elena",
        home_href: "/home?principal=elena",
        brand_name: "Portico Portal",
        dev_default_sym: "AAPL",
        dev_default_slice: "markets",
        can_use_dev_harness: False,
        portal_ui_debug: False,
        show_demo_guide: False,
        tenant_buttons: [],
        nav_groups: [],
    })
    ov_eng = ShellViews.render_shell_overlays_html({
        active_path: "/workflows",
        principal_slug: "sam",
        home_href: "/home?principal=sam",
        brand_name: "Portico Portal",
        dev_default_sym: "AAPL",
        dev_default_slice: "markets",
        can_use_dev_harness: True,
        portal_ui_debug: True,
        show_demo_guide: True,
        tenant_buttons: [],
        nav_groups: [],
    })
    ff_h.contains("data-screen=\"feature-disabled\"")
        and ff_h.contains("slice.sql_workbench")
        and den_h.contains("portico-restricted is-revoked")
        and top_h.contains("data-shell-topbar-roc-ssr=\"true\"")
        and !top_h.contains("btn-demo-guide-toggle")
        and top_demo.contains("btn-demo-guide-toggle")
        and top_h.contains("5 capabilities")
        and nav_h.contains("data-shell-sidenav-roc-ssr=\"true\"")
        and nav_h.contains("side-nav-link is-active")
        and !nav_h.contains("btn-side-dev-harness")
        and nav_eng.contains("btn-side-dev-harness")
        and !ov_denied.contains("portico-dev-harness")
        and !ov_denied.contains("portico-demo-guide-drawer")
        and ov_eng.contains("portico-dev-harness")
        and ov_eng.contains("portico-demo-guide-drawer")
        and ov_eng.contains("dev-toggle-diagnostics")
        and ov_eng.contains("dev-toggle-portal-ui-debug")
}
