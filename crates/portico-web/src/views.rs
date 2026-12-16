use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use portico_core::{
    AuditDecision, AuditRecord, ChildWorkflowLink, CompositionPolicy, JoinPolicy, NavItemSpec,
    ServiceActionSpec, SodPolicy, TaskStatus, ValidatedWorkflowDef, WidgetRuntime, WorkflowNode,
    WorkflowStatus,
};
use portico_kernel::{McpToolSpec, WorkflowInstanceView, WorkflowTaskView};

use crate::extension::{PortalBrand, PortalNavItem};
use crate::handlers::{MfeOverride, StagedPolicyDraft, active_csp_nonce, percent_encode_query};
use crate::persona::{
    HealthTone, PersonaExperienceMeta, PersonaExperienceSpec, PersonaSectionSpec,
    ResolvedPersonaChoice,
};
use crate::principal::{DevPrincipalSpec, ResolvedPrincipal};
use crate::registry::{CatalogWidget, NavGroup, SliceRegistry};

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Safely escapes `</` sequences inside inline `<script type="application/json">` blocks.
fn json_script_safe(raw_json: &str) -> String {
    raw_json.replace("</", "<\\/")
}

/// Zero-dependency inline SVG `<symbol>` sprite (Lucide-style 24x24 `1.75px` stroke glyphs).
/// Referenced via `<svg class="portico-icon"><use href="#portico-ic-..."/></svg>` so `currentColor`
/// automatically adapts across Light, Dark, High-Contrast, and white-label themes.
fn render_svg_icon_sprite() -> &'static str {
    r#"<svg xmlns="http://www.w3.org/2000/svg" width="0" height="0" style="position:absolute;width:0;height:0;overflow:hidden;" aria-hidden="true">
  <defs>
    <symbol id="portico-ic-home" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></symbol>
    <symbol id="portico-ic-search" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></symbol>
    <symbol id="portico-ic-database" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></symbol>
    <symbol id="portico-ic-workflow" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/></symbol>
    <symbol id="portico-ic-chart" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/></symbol>
    <symbol id="portico-ic-bolt" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></symbol>
    <symbol id="portico-ic-radio" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="2"/><path d="M16.24 7.76a6 6 0 0 1 0 8.49m-8.48-.01a6 6 0 0 1 0-8.49m11.31-2.82a10 10 0 0 1 0 14.14m-14.14 0a10 10 0 0 1 0-14.14"/></symbol>
    <symbol id="portico-ic-activity" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></symbol>
    <symbol id="portico-ic-grid" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></symbol>
    <symbol id="portico-ic-layers" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></symbol>
    <symbol id="portico-ic-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></symbol>
    <symbol id="portico-ic-lock" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></symbol>
    <symbol id="portico-ic-cpu" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></symbol>
    <symbol id="portico-ic-chevron-left" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"/></symbol>
    <symbol id="portico-ic-chevron-right" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></symbol>
    <symbol id="portico-ic-pin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></symbol>
    <symbol id="portico-ic-bell" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></symbol>
    <symbol id="portico-ic-sparkles" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3L12 3Z"/></symbol>
    <symbol id="portico-ic-maximize" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></symbol>
    <symbol id="portico-ic-sliders" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></symbol>
    <symbol id="portico-ic-terminal" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></symbol>
    <symbol id="portico-ic-code" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></symbol>
    <symbol id="portico-ic-book-open" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/></symbol>
    <symbol id="portico-ic-message-circle" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M7.9 20A9 9 0 1 0 4 16.1L2 22Z"/></symbol>
    <symbol id="portico-ic-store" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="m2 7 4.41-4.41A2 2 0 0 1 7.83 2h8.34a2 2 0 0 1 1.42.59L22 7"/><path d="M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8"/><path d="M15 22v-4a2 2 0 0 0-2-2h-2a2 2 0 0 0-2 2v4"/><path d="M2 7h20"/><path d="M22 7v3a2 2 0 0 1-2 2 2.7 2.7 0 0 1-1.59-.63.7.7 0 0 0-.82 0A2.7 2.7 0 0 1 16 12a2.7 2.7 0 0 1-1.59-.63.7.7 0 0 0-.82 0A2.7 2.7 0 0 1 12 12a2.7 2.7 0 0 1-1.59-.63.7.7 0 0 0-.82 0A2.7 2.7 0 0 1 8 12a2.7 2.7 0 0 1-1.59-.63.7.7 0 0 0-.82 0A2.7 2.7 0 0 1 4 12a2 2 0 0 1-2-2V7"/></symbol>
    <symbol id="portico-ic-git-branch" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><path d="M10.5 7.6 6.5 16.4"/><path d="M13.5 7.6 17.5 16.4"/><line x1="8" y1="19" x2="16" y2="19"/></symbol>
    <symbol id="portico-ic-inbox" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></symbol>
    <symbol id="portico-ic-shield-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="2" width="8" height="4" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="m9 14 2 2 4-4"/></symbol>
    <symbol id="portico-ic-layout" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></symbol>
    <symbol id="portico-ic-keyboard" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M6 8h.01M10 8h.01M14 8h.01M18 8h.01M6 12h.01M10 12h.01M14 12h.01M18 12h.01M7 16h10"/></symbol>
    <symbol id="portico-ic-menu" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></symbol>
    <symbol id="portico-ic-user" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></symbol>
  </defs>
</svg>"#
}

fn svg_icon_id(raw_name: &str) -> &'static str {
    match raw_name.trim().to_ascii_lowercase().as_str() {
        "home" => "portico-ic-home",
        "search" => "portico-ic-search",
        "database" | "catalog" => "portico-ic-database",
        "workflow" | "workflows" => "portico-ic-workflow",
        "chart" => "portico-ic-chart",
        "bolt" | "zap" => "portico-ic-bolt",
        "radio" => "portico-ic-radio",
        "activity" | "pulse" => "portico-ic-activity",
        "layers" | "depth" => "portico-ic-layers",
        "shield" | "audit" => "portico-ic-shield",
        "lock" | "policy" => "portico-ic-lock",
        "cpu" | "agent" => "portico-ic-cpu",
        "chevron-left" => "portico-ic-chevron-left",
        "chevron-right" => "portico-ic-chevron-right",
        "pin" => "portico-ic-pin",
        "bell" => "portico-ic-bell",
        "sparkles" => "portico-ic-sparkles",
        "maximize" => "portico-ic-maximize",
        "sliders" => "portico-ic-sliders",
        "terminal" => "portico-ic-terminal",
        "code" => "portico-ic-code",
        "book-open" | "book" | "glossary" => "portico-ic-book-open",
        "message-circle" | "qa" | "chat" => "portico-ic-message-circle",
        "store" | "marketplace" => "portico-ic-store",
        "git-branch" | "network" | "semantic" => "portico-ic-git-branch",
        "inbox" | "delivery" | "demand" => "portico-ic-inbox",
        "shield-check" | "clipboard-check" | "compliance" => "portico-ic-shield-check",
        "layout" | "workspace" => "portico-ic-layout",
        "keyboard" => "portico-ic-keyboard",
        "menu" => "portico-ic-menu",
        "user" | "profile" => "portico-ic-user",
        _ => "portico-ic-grid",
    }
}

fn concise_nav_label<'a>(raw: &'a str, brand: &'a PortalBrand) -> &'a str {
    let trimmed = raw.trim();
    if let Some(overridden) = brand.nav_label_overrides.get(trimmed) {
        return overridden.as_str();
    }
    match trimmed {
        "Composable Canvas" => "Workspace",
        "Immutable Audit Ledger" => "Audit Ledger",
        "Live Ops & JWKS" => "Live Ops",
        other => other,
    }
}

fn first_governor_spec(dev_principals: &[DevPrincipalSpec]) -> Option<&DevPrincipalSpec> {
    dev_principals.iter().find(|spec| spec.resolved.is_governor())
}

#[allow(clippy::too_many_arguments)]
fn render_restricted_card(
    route: &str,
    principal_slug: &str,
    brand: &PortalBrand,
    dev_principals: &[DevPrincipalSpec],
    title: &str,
    denial_reason: &str,
    help_suffix: &str,
) -> String {
    let (has_gov, gov_href, gov_label) = first_governor_spec(dev_principals).map_or_else(
        || (false, String::new(), String::new()),
        |gov| (true, format!("{route}?principal={}", gov.slug), gov.label.clone()),
    );
    let home = if brand.home_path.is_empty() {
        "/workspace"
    } else {
        brand.home_path.as_str()
    };
    crate::generated::persona_views::render_restricted_card_html(
        crate::generated::persona_views::RestrictedCardModel {
            action_label: "Action::ViewAudit".to_owned(),
            title: title.to_owned(),
            denial_reason: denial_reason.to_owned(),
            help_prefix: "Sign in with a ".to_owned(),
            role_code_1: "data_governor".to_owned(),
            role_code_2: "data_owner".to_owned(),
            help_suffix: help_suffix.to_owned(),
            cta: crate::generated::persona_views::RestrictedCta {
                has_gov,
                gov_href,
                gov_label,
                home_href: format!("{home}?principal={principal_slug}"),
            },
        },
    )
}

#[allow(clippy::struct_excessive_bools)]
pub struct ShellParams<'a> {
    pub brand: &'a PortalBrand,
    pub dev_principals: &'a [DevPrincipalSpec],
    pub shell_config: &'a serde_json::Value,
    pub feature_flags: &'a std::collections::BTreeMap<String, bool>,
    pub can_use_dev_harness: bool,
    pub portal_ui_debug: bool,
    pub extra_widget_entries: &'a [String],
    pub extra_nav_items: &'a [PortalNavItem],
    pub active_path: &'a str,
    pub page_title: &'a str,
    pub breadcrumb_group: &'a str,
    pub breadcrumb_page: &'a str,
    pub breadcrumb_dynamic: &'a str,
    pub composition: CompositionPolicy,
    pub resolved: &'a ResolvedPrincipal,
    pub obo_revoked: bool,
    pub top_nav: &'a [NavItemSpec],
    pub nav_groups: &'a [NavGroup],
    pub audit_count: usize,
    pub persona_metas: &'a [PersonaExperienceMeta],
    pub active_persona_short: Option<&'a str>,
    pub open_workflow_tasks: usize,
    pub notification_count: usize,
    pub has_workflows: bool,
    pub registry: &'a SliceRegistry,
    pub import_map_json: &'a str,
    pub asset_v: u64,
    pub mfe_override: Option<&'a MfeOverride>,
    pub body_html: &'a str,
}

fn nav_flag_key_for_path(path: &str) -> Option<String> {
    let slug: String = path
        .trim_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if slug.is_empty() {
        None
    } else {
        Some(format!("ui.nav.{slug}"))
    }
}

fn slice_flag_key_for_path(registry: &SliceRegistry, path: &str) -> Option<String> {
    if let Some(key) = crate::feature_flags::route_flag_key(path) {
        return Some(key.to_owned());
    }
    if let Some(sid) = path.strip_prefix("/s/").and_then(|rest| rest.split('/').next())
        && !sid.is_empty()
    {
        return Some(format!("slice.{sid}"));
    }
    registry
        .slices
        .iter()
        .find(|s| {
            s.manifest
                .navigation
                .side_nav
                .iter()
                .any(|n| n.path.as_str() == path)
                || s.manifest
                    .navigation
                    .routes
                    .iter()
                    .any(|r| r.pattern.as_str() == path)
        })
        .map(|s| format!("slice.{}", s.manifest.id.as_str()))
}

pub fn render_portal_shell(params: &ShellParams<'_>) -> String {
    use crate::generated::shell_views::{
        NavGroupModel, NavItemModel, SelectOpt, ShellMainHeaderModel, ShellOverlaysModel,
        ShellSidenavModel, ShellTopbarModel, SiblingLinkModel, TenantBtnModel,
        render_shell_main_header_html, render_shell_overlays_html, render_shell_sidenav_html,
        render_shell_topbar_html,
    };

    let principal_slug = params.resolved.principal_slug.as_str();
    let accent = params.resolved.visual_accent.as_data_role();
    let total_policies: usize = params.registry.slices.iter().map(|s| s.policy_count).sum();
    let home_path = if params.brand.home_path.is_empty() {
        "/workspace"
    } else {
        params.brand.home_path.as_str()
    };

    let mut principal_options = Vec::new();
    if params.dev_principals.is_empty() {
        principal_options.push(SelectOpt {
            value: principal_slug.to_owned(),
            label: params.resolved.display_name.clone(),
            selected: true,
        });
    } else {
        let mut matched = false;
        for spec in params.dev_principals {
            let is_selected = spec.slug.eq_ignore_ascii_case(principal_slug);
            if is_selected {
                matched = true;
            }
            principal_options.push(SelectOpt {
                value: spec.slug.clone(),
                label: spec.label.clone(),
                selected: is_selected,
            });
        }
        if !matched {
            principal_options.push(SelectOpt {
                value: principal_slug.to_owned(),
                label: params.resolved.display_name.clone(),
                selected: true,
            });
        }
    }

    let active_delegation = params
        .resolved
        .principal
        .delegation_id()
        .map(portico_core::DelegationId::as_str);

    let nav_href = |route: &str| {
        crate::request_context::PortalHref::for_resolved(params.resolved, route).into_string()
    };

    let make_home_nav_item = |active_path: &str, home_path: &str| -> NavItemModel {
        let is_active = active_path == "/home"
            || active_path.starts_with("/home/")
            || (active_path == "/" && home_path == "/home");
        let title = params
            .active_persona_short
            .filter(|s| !s.is_empty())
            .map_or_else(|| "Home".to_owned(), |s| format!("Home · {s}"));
        NavItemModel {
            nav_id: "persona-home".to_owned(),
            href: nav_href("/home"),
            icon_id: svg_icon_id("home").to_owned(),
            label: "Home".to_owned(),
            short_badge: String::new(),
            tooltip: "Home".to_owned(),
            title,
            is_active,
            badge_text: params.open_workflow_tasks.to_string(),
            badge_topic: "portico.event.v1.workflow_updated".to_owned(),
            is_workflow_count: true,
        }
    };

    let make_workflows_nav_item = |active_path: &str| -> NavItemModel {
        let is_active = active_path == "/workflows" || active_path.starts_with("/workflows/");
        NavItemModel {
            nav_id: "workflows".to_owned(),
            href: nav_href("/workflows"),
            icon_id: svg_icon_id("workflow").to_owned(),
            label: "Workflows".to_owned(),
            short_badge: String::new(),
            tooltip: "Workflows".to_owned(),
            title: "Durable Workflows Console".to_owned(),
            is_active,
            badge_text: params.open_workflow_tasks.to_string(),
            badge_topic: "portico.event.v1.workflow_updated".to_owned(),
            is_workflow_count: true,
        }
    };

    let mut nav_groups_roc = Vec::new();
    let mut sibling_links = Vec::new();

    let show_workflows_nav = !params.persona_metas.is_empty() || params.has_workflows;
    let has_discover_group = params
        .nav_groups
        .iter()
        .any(|g| g.name.eq_ignore_ascii_case("Discover"));
    if !params.persona_metas.is_empty() && !has_discover_group {
        nav_groups_roc.push(NavGroupModel {
            name: "Discover".to_owned(),
            items: vec![make_home_nav_item(params.active_path, home_path)],
        });
    }

    let is_flag_on = |key: &str| params.feature_flags.get(key).copied().unwrap_or(true);
    let is_route_visible = |path: &str| {
        slice_flag_key_for_path(params.registry, path).is_none_or(|key| is_flag_on(&key))
            && nav_flag_key_for_path(path).is_none_or(|key| is_flag_on(&key))
    };

    let mut workflows_placed = false;

    for group in params.nav_groups {
        let mut items = Vec::new();
        let group_matches_bc = group.name.eq_ignore_ascii_case(params.breadcrumb_group);
        if group.name.eq_ignore_ascii_case("Discover") && !params.persona_metas.is_empty() {
            items.push(make_home_nav_item(params.active_path, home_path));
            if group_matches_bc {
                sibling_links.push(SiblingLinkModel {
                    href: nav_href("/home"),
                    icon_id: svg_icon_id("home").to_owned(),
                    label: "Home".to_owned(),
                    is_active: params.active_path == "/home"
                        || params.active_path.starts_with("/home/"),
                });
            }
        }
        if group.name.eq_ignore_ascii_case("Trust") && show_workflows_nav {
            workflows_placed = true;
            items.push(make_workflows_nav_item(params.active_path));
            if group_matches_bc {
                sibling_links.push(SiblingLinkModel {
                    href: nav_href("/workflows"),
                    icon_id: svg_icon_id("workflow").to_owned(),
                    label: "Workflows".to_owned(),
                    is_active: params.active_path == "/workflows"
                        || params.active_path.starts_with("/workflows/"),
                });
            }
        }
        for extra in params
            .extra_nav_items
            .iter()
            .filter(|e| e.group.eq_ignore_ascii_case(&group.name) && is_route_visible(&e.path))
        {
            let prefix = format!("{}/", extra.path.trim_end_matches('/'));
            let is_active =
                params.active_path == extra.path || params.active_path.starts_with(&prefix);
            let href = nav_href(&extra.path);
            let icon_id = svg_icon_id(&extra.icon).to_owned();
            items.push(NavItemModel {
                nav_id: extra.id.clone(),
                href: href.clone(),
                icon_id: icon_id.clone(),
                label: extra.label.clone(),
                short_badge: String::new(),
                tooltip: extra.label.clone(),
                title: extra.label.clone(),
                is_active,
                badge_text: extra.badge.clone().unwrap_or_default(),
                badge_topic: String::new(),
                is_workflow_count: false,
            });
            if group_matches_bc {
                sibling_links.push(SiblingLinkModel {
                    href,
                    icon_id,
                    label: extra.label.clone(),
                    is_active,
                });
            }
        }
        for item in &group.items {
            let item_path = item.path.as_str();
            if !is_route_visible(item_path) {
                continue;
            }
            let is_active =
                is_manifest_nav_item_active(params.active_path, item_path, home_path);
            let href = nav_href(item_path);
            let short_label = concise_nav_label(&item.label, params.brand);
            let icon_id = svg_icon_id(&item.icon).to_owned();
            let (badge_text, badge_topic) = if item_path == "/audit" {
                (
                    params.audit_count.to_string(),
                    "portico.event.v1.audit_updated".to_owned(),
                )
            } else {
                (String::new(), String::new())
            };
            items.push(NavItemModel {
                nav_id: item.id.clone(),
                href: href.clone(),
                icon_id: icon_id.clone(),
                label: short_label.to_owned(),
                short_badge: String::new(),
                tooltip: short_label.to_owned(),
                title: item.label.clone(),
                is_active,
                badge_text,
                badge_topic,
                is_workflow_count: false,
            });
            if group_matches_bc {
                sibling_links.push(SiblingLinkModel {
                    href,
                    icon_id,
                    label: short_label.to_owned(),
                    is_active,
                });
            }
        }
        if !items.is_empty() {
            nav_groups_roc.push(NavGroupModel {
                name: group.name.clone(),
                items,
            });
        }
    }

    if show_workflows_nav && !workflows_placed {
        nav_groups_roc.push(NavGroupModel {
            name: "Trust".to_owned(),
            items: vec![make_workflows_nav_item(params.active_path)],
        });
        if params.breadcrumb_group.eq_ignore_ascii_case("Trust") {
            sibling_links.push(SiblingLinkModel {
                href: nav_href("/workflows"),
                icon_id: svg_icon_id("workflow").to_owned(),
                label: "Workflows".to_owned(),
                is_active: params.active_path == "/workflows"
                    || params.active_path.starts_with("/workflows/"),
            });
        }
    }

    if sibling_links.is_empty() {
        for item in params.top_nav {
            if !is_route_visible(item.path.as_str()) {
                continue;
            }
            sibling_links.push(SiblingLinkModel {
                href: nav_href(item.path.as_str()),
                icon_id: String::new(),
                label: concise_nav_label(&item.label, params.brand).to_owned(),
                is_active: false,
            });
        }
    }

    let mut widget_entries: Vec<String> = Vec::new();
    for slice in &params.registry.slices {
        for w in &slice.manifest.widgets {
            if matches!(w.runtime, WidgetRuntime::RocWc | WidgetRuntime::ScopedWc)
                && std::path::Path::new(&w.entry)
                    .extension()
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs")
                    })
                && !widget_entries.iter().any(|existing| existing == &w.entry)
            {
                widget_entries.push(w.entry.clone());
            }
        }
    }
    for extra in params.extra_widget_entries {
        if !extra.trim().is_empty() && !widget_entries.iter().any(|existing| existing == extra) {
            widget_entries.push(extra.clone());
        }
    }
    let widget_entries_json = json_script_safe(
        &serde_json::to_string(&widget_entries).unwrap_or_else(|_| "[]".to_owned()),
    );
    let mut merged_shell_config = params.shell_config.clone();
    if let Some(obj) = merged_shell_config.as_object_mut() {
        obj.insert(
            "featureFlags".to_owned(),
            serde_json::to_value(params.feature_flags).unwrap_or_else(|_| serde_json::json!({})),
        );
    }
    let shell_config_json = json_script_safe(
        &serde_json::to_string(&merged_shell_config).unwrap_or_else(|_| "{}".to_owned()),
    );
    let copilot_flag_attr = if is_flag_on("ui.agent_drawer") && is_flag_on("ui.copilot_drawer") {
        "on"
    } else {
        "off"
    };

    let preload_fonts_html =
        params
            .brand
            .preload_fonts
            .iter()
            .fold(String::new(), |mut acc, font| {
                let _ = write!(
                    acc,
                    "\n  <link rel=\"preload\" href=\"{}\" as=\"font\" type=\"font/woff2\" crossorigin />",
                    html_escape(font)
                );
                acc
            });

    let extra_stylesheets_html =
        params
            .brand
            .extra_stylesheets
            .iter()
            .fold(String::new(), |mut acc, css| {
                let sep = if css.contains('?') { "&" } else { "?" };
                let _ = write!(
                    acc,
                    "\n  <link rel=\"stylesheet\" href=\"{}{sep}v={}\" />",
                    html_escape(css),
                    params.asset_v
                );
                acc
            });

    let favicon_html = if params.brand.favicon_src.is_empty() {
        String::new()
    } else {
        let sep = if params.brand.favicon_src.contains('?') {
            "&"
        } else {
            "?"
        };
        format!(
            "\n  <link rel=\"icon\" type=\"image/svg+xml\" href=\"{}{sep}v={}\" />",
            html_escape(&params.brand.favicon_src),
            params.asset_v
        )
    };

    let auth_source = params.resolved.auth_source;
    let is_impersonating = params.resolved.impersonator.is_some();
    let body_cls = if is_impersonating {
        r#" class="portico-is-impersonating""#
    } else {
        ""
    };

    let view_as_options: Vec<SelectOpt> = if params.resolved.is_governor() {
        let targets: Vec<&DevPrincipalSpec> = params
            .dev_principals
            .iter()
            .filter(|spec| {
                spec.impersonatable && !spec.slug.eq_ignore_ascii_case(principal_slug)
            })
            .collect();
        if targets.is_empty() {
            Vec::new()
        } else {
            std::iter::once(SelectOpt {
                value: String::new(),
                label: "View As…".to_owned(),
                selected: true,
            })
            .chain(targets.into_iter().map(|target| SelectOpt {
                value: target.slug.clone(),
                label: format!("View As {}", target.label),
                selected: false,
            }))
            .collect()
        }
    } else {
        Vec::new()
    };

    let read_only_attr = if params.resolved.read_only {
        "true"
    } else {
        "false"
    };
    let impersonator_attr = params.resolved.impersonator.as_deref().unwrap_or("");
    let active_path_esc = html_escape(params.active_path);
    let csp_nonce = active_csp_nonce();
    let tenant_id_esc = html_escape(&params.resolved.tenant_id);

    let mut tenant_buttons = vec![
        TenantBtnModel {
            tenant_id: "production".to_owned(),
            label: "Production".to_owned(),
        },
        TenantBtnModel {
            tenant_id: "sandbox".to_owned(),
            label: "Sandbox".to_owned(),
        },
    ];
    if let Some(map) = params
        .shell_config
        .get("tenants")
        .and_then(serde_json::Value::as_object)
    {
        for (k, v) in map {
            if !tenant_buttons.iter().any(|existing| existing.tenant_id == *k) {
                let label = v
                    .get("label")
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| v.as_str())
                    .unwrap_or(k.as_str())
                    .to_owned();
                tenant_buttons.push(TenantBtnModel {
                    tenant_id: k.clone(),
                    label,
                });
            }
        }
    }

    let dev_default_sym = params
        .shell_config
        .get("devHarnessDefaults")
        .and_then(|d| d.get("symbol"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("ITEM-1");
    let dev_default_slice = params
        .shell_config
        .get("devHarnessDefaults")
        .and_then(|d| d.get("slice"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            params
                .registry
                .slices
                .first()
                .map(|s| s.manifest.id.as_str())
        })
        .unwrap_or("slice");

    let doc_title = if params.brand.subtitle.is_empty() {
        format!("{} — {}", params.page_title, params.brand.name)
    } else {
        format!(
            "{} — {} ({})",
            params.page_title, params.brand.name, params.brand.subtitle
        )
    };

    let show_demo_guide = params
        .feature_flags
        .get("ui.demo_guide")
        .copied()
        .unwrap_or(false);
    let home_href = format!("{home_path}?principal={principal_slug}");
    let topbar_html = render_shell_topbar_html(ShellTopbarModel {
        is_impersonating,
        display_name: params.resolved.display_name.clone(),
        principal_slug: principal_slug.to_owned(),
        impersonator: impersonator_attr.to_owned(),
        home_href: home_href.clone(),
        brand_name: params.brand.name.clone(),
        brand_logo_src: params.brand.logo_src.clone(),
        brand_subtitle: params.brand.subtitle.clone(),
        ops_href: format!("/ops?principal={principal_slug}"),
        slice_count: params.registry.slices.len() as u64,
        total_policies: total_policies as u64,
        view_as_options,
        principal_options,
        has_delegation: active_delegation.is_some(),
        delegation_id: active_delegation.unwrap_or("").to_owned(),
        obo_revoked: params.obo_revoked,
        show_demo_guide,
        notification_count: params.notification_count as u64,
    });

    let profile_href = nav_href("/profile");
    let is_profile_active =
        params.active_path == "/profile" || params.active_path.starts_with("/profile/");
    let sidenav_html = render_shell_sidenav_html(ShellSidenavModel {
        groups: nav_groups_roc.clone(),
        composition_mode: params.composition.as_str().to_owned(),
        total_policies: total_policies as u64,
        can_use_dev_harness: params.can_use_dev_harness,
        profile_href: profile_href.clone(),
        is_profile_active,
    });

    let (has_mfe_override, override_slice_id, override_manifest_url) = params
        .mfe_override
        .map_or_else(
            || (false, String::new(), String::new()),
            |ov| (true, ov.slice_id.clone(), ov.manifest_url.clone()),
        );
    let main_header_html = render_shell_main_header_html(ShellMainHeaderModel {
        breadcrumb_group: params.breadcrumb_group.to_owned(),
        breadcrumb_page: params.breadcrumb_page.to_owned(),
        breadcrumb_dynamic: params.breadcrumb_dynamic.to_owned(),
        sibling_links,
        display_name: params.resolved.display_name.clone(),
        user_initials: params.resolved.initials.clone(),
        profile_href,
        role_badge: params.resolved.role_display_label(),
        auth_source: auth_source.to_owned(),
        has_delegation: active_delegation.is_some(),
        delegation_id: active_delegation.unwrap_or("").to_owned(),
        obo_revoked: params.obo_revoked,
        has_mfe_override,
        override_slice_id,
        override_manifest_url,
        override_clear_href: format!("{}?principal={principal_slug}", params.active_path),
    });

    let overlays_html = render_shell_overlays_html(ShellOverlaysModel {
        active_path: params.active_path.to_owned(),
        principal_slug: principal_slug.to_owned(),
        home_href,
        brand_name: params.brand.name.clone(),
        dev_default_sym: dev_default_sym.to_owned(),
        dev_default_slice: dev_default_slice.to_owned(),
        can_use_dev_harness: params.can_use_dev_harness,
        portal_ui_debug: params.portal_ui_debug,
        show_demo_guide,
        tenant_buttons,
        nav_groups: nav_groups_roc,
    });

    let icon_sprite = render_svg_icon_sprite();
    let dev_harness_attr = if params.can_use_dev_harness {
        "true"
    } else {
        "false"
    };
    let portal_ui_debug_attr = if params.portal_ui_debug {
        "true"
    } else {
        "false"
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en" dir="ltr" data-role="{accent}" data-principal="{principal_slug_esc}" data-tenant-id="{tenant_id_esc}" data-auth-source="{auth_source}" data-read-only="{read_only_attr}" data-impersonator="{impersonator_esc}" data-active-path="{active_path_esc}" data-ff-copilot="{copilot_flag_attr}" data-dev-harness="{dev_harness_attr}" data-portal-ui-debug="{portal_ui_debug_attr}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light" />
  <script nonce="{csp_nonce}">(function(){{try{{var h=document.documentElement;var pr=h.dataset.principal||"default";var raw=localStorage.getItem("portico.prefs.v2."+pr)||localStorage.getItem("portico.prefs.v1")||"{{}}";var p=JSON.parse(raw);var m=document.querySelector('meta[name="color-scheme"]');if(p.theme&&p.theme!=="system"){{h.dataset.theme=p.theme;if(m)m.content=p.theme==="light"?"light":"dark";}}if(p.density)h.dataset.density=p.density;if(p.tenant)h.dataset.tenant=p.tenant;if(p.sidebar_collapsed)h.dataset.railCollapsed="true";if(p.locale){{h.lang=p.locale;h.dir=/^(ar|he|fa|ur)\b/i.test(p.locale)?"rtl":"ltr";}}var dg=localStorage.getItem("portico.demo.guide.v1")||sessionStorage.getItem("portico.demo.guide.v1");if(dg&&JSON.parse(dg).open)h.dataset.demoGuideOpen="true";if(h.dataset.devHarness==="true"&&localStorage.getItem("portico.dev.diagnostics.v1")==="on"){{h.dataset.devDiagnostics="on";}}}}catch(e){{}}}})();</script>
  <meta name="portico-asset-v" content="{asset_v}" />
  <title>{doc_title}</title>{favicon_html}{preload_fonts_html}
  <link rel="stylesheet" href="/static/styles/tokens.css?v={asset_v}" />
  <link rel="stylesheet" href="/static/styles/portal.css?v={asset_v}" />{extra_stylesheets_html}
  <link rel="expect" href="#portico-main-content" blocking="render" />
  <script type="importmap" nonce="{csp_nonce}">
{import_map_json}
  </script>
  <script id="portico-shell-config" type="application/json">{shell_config_json}</script>
  <script id="portico-widget-entries" type="application/json">{widget_entries_json}</script>
</head>
<body{body_cls}>
  {icon_sprite}
  <a href="#portico-main-content" class="portico-skip-link">Skip to main content</a>
  {topbar_html}
  <div class="portico-shell">
    {sidenav_html}
    <main id="portico-main-content" class="portico-main" tabindex="-1">
      {main_header_html}
      {body_html}
    </main>
  </div>
  {overlays_html}
  <script type="module" nonce="{csp_nonce}" src="/static/shared/portico-portal-shell.js?v={asset_v}"></script>
</body>
</html>"##,
        doc_title = html_escape(&doc_title),
        principal_slug_esc = html_escape(principal_slug),
        import_map_json = params.import_map_json,
        asset_v = params.asset_v,
        body_html = params.body_html,
        impersonator_esc = html_escape(impersonator_attr),
    )
}

fn build_workspace_catalog_artifacts(
    catalog: &[CatalogWidget],
) -> (Vec<crate::generated::persona_views::WorkspaceCatalogBtn>, String) {
    let mut catalog_buttons = Vec::with_capacity(catalog.len());
    let mut catalog_json_items = Vec::with_capacity(catalog.len());

    for item in catalog {
        let w = &item.spec;
        let runtime = w.runtime.as_str();
        let zoomable = w.sizing.zoomable;
        let cols = w.sizing.min_cols.max(4);
        let zoom_tag = if zoomable { " · Zoomable" } else { "" };
        let debug_tag = format!("{runtime}{zoom_tag}");
        let display_title = w
            .id
            .split(['-', '_'])
            .filter(|s| !s.is_empty())
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        catalog_buttons.push(crate::generated::persona_views::WorkspaceCatalogBtn {
            widget_id: w.id.clone(),
            label: display_title.clone(),
            debug_tag,
        });
        let uses_channel = w.attrs.iter().any(|attr| attr == "channel");
        catalog_json_items.push(serde_json::json!({
            "id": w.id,
            "slice_id": item.slice_id,
            "tag": w.tag.as_str(),
            "runtime": runtime,
            "entry": w.entry,
            "zoomable": zoomable,
            "uses_channel": uses_channel,
            "min_cols": cols,
            "title": display_title,
            "is_iframe": w.runtime == WidgetRuntime::Iframe,
            "is_render_slot": w.runtime == WidgetRuntime::RenderSlot,
            "sse": if w.runtime == WidgetRuntime::RenderSlot { format!("/mfe/{}/sse", item.slice_id) } else { String::new() },
        }));
    }

    let catalog_json = json_script_safe(
        &serde_json::to_string(&catalog_json_items).unwrap_or_else(|_| "[]".into()),
    );
    (catalog_buttons, catalog_json)
}

pub fn render_workspace_body(
    principal_slug: &str,
    catalog: &[CatalogWidget],
    shell_config: &serde_json::Value,
) -> String {
    let (catalog_buttons, catalog_json) = build_workspace_catalog_artifacts(catalog);

    let view_options: Vec<crate::generated::persona_views::WorkspaceViewOption> = shell_config
        .get("workspaceLabels")
        .and_then(serde_json::Value::as_object)
        .filter(|labels| !labels.is_empty())
        .map_or_else(Vec::new, |labels| {
            labels
                .iter()
                .map(|(key, val)| crate::generated::persona_views::WorkspaceViewOption {
                    key: key.clone(),
                    label: val.as_str().unwrap_or(key.as_str()).to_owned(),
                })
                .collect()
        });

    let header_html = crate::generated::persona_views::render_workspace_header_html(
        crate::generated::persona_views::WorkspaceHeaderModel {
            catalog_count: catalog.len() as u64,
            view_options,
            catalog_buttons,
        },
    );
    let grid_html =
        crate::generated::persona_views::render_workspace_grid_html(principal_slug.to_owned());

    format!(
        r#"{header_html}
<script id="portico-widget-catalog" type="application/json">{catalog_json}</script>
{grid_html}"#,
    )
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AuditFilterView<'a> {
    pub decision: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub trace_id: &'a str,
    pub total_count: usize,
}

fn build_audit_query_string(filter: &AuditFilterView<'_>, extra: Option<(&str, &str)>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut push_param = |k: &str, v: &str| {
        if !v.is_empty() {
            let encoded: String = v
                .bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b':' => {
                        char::from(b).to_string()
                    }
                    _ => format!("%{b:02X}"),
                })
                .collect();
            parts.push(format!("{k}={encoded}"));
        }
    };
    push_param("decision", filter.decision);
    push_param("actor", filter.actor);
    push_param("action", filter.action);
    push_param("trace_id", filter.trace_id);
    if let Some((k, v)) = extra {
        push_param(k, v);
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn build_audit_ledger_data(
    records: &[AuditRecord],
    principal_slug: &str,
    filter: &AuditFilterView<'_>,
) -> (
    Vec<crate::generated::audit_views::AuditEntryRow>,
    crate::generated::audit_views::AuditLedgerState,
) {
    use crate::generated::audit_views::{AuditEntryRow, AuditLedgerState};

    let mut allow_count = 0u64;
    let mut deny_count = 0u64;
    let mut revoked_count = 0u64;
    let mut unique_traces = std::collections::BTreeSet::<&str>::new();
    let latest_seq = records.iter().map(|r| r.sequence).max().unwrap_or(0);

    for rec in records {
        match rec.decision {
            AuditDecision::Allow => allow_count += 1,
            AuditDecision::Deny => deny_count += 1,
            AuditDecision::Revoked => revoked_count += 1,
        }
        if let Some(tid) = rec.trace_id.as_deref().filter(|s| !s.is_empty()) {
            unique_traces.insert(tid);
        }
    }

    let encoded_p = percent_encode_query(principal_slug);
    let rows: Vec<AuditEntryRow> = records
        .iter()
        .rev()
        .map(|rec| {
            let decision_pill = match rec.decision {
                AuditDecision::Allow => "pill pill-success",
                AuditDecision::Deny => "pill pill-warning",
                AuditDecision::Revoked => "pill pill-danger",
            };
            let trace_id = rec.trace_id.clone().unwrap_or_default();
            let trace_short: String = trace_id
        .chars()
        .take(crate::constants::TRACE_ID_SHORT_LEN)
        .collect();
            let trace_filter_href = if trace_id.is_empty() {
                String::new()
            } else {
                format!(
                    "/audit?principal={encoded_p}&trace_id={}",
                    percent_encode_query(&trace_id)
                )
            };
            AuditEntryRow {
                sequence: rec.sequence,
                trace_id,
                trace_short,
                trace_filter_href,
                actor_id: rec.actor_id.clone(),
                subject_id: rec.subject_id.clone().unwrap_or_default(),
                delegation_id: rec.delegation_id.clone().unwrap_or_default(),
                principal_kind: rec.principal_kind.clone(),
                action: rec.action.as_str().to_owned(),
                resource: rec.resource.clone(),
                decision: rec.decision.as_str().to_owned(),
                decision_pill: decision_pill.to_owned(),
                reason: rec.reason.clone(),
                policy_ids_csv: rec.policy_ids.join(", "),
            }
        })
        .collect();

    let json_url = format!("/api/audit{}", build_audit_query_string(filter, None));
    let csv_url = format!(
        "/api/audit{}",
        build_audit_query_string(filter, Some(("format", "csv")))
    );
    let st = AuditLedgerState {
        principal_slug: principal_slug.to_owned(),
        decision: filter.decision.to_owned(),
        decision_lower: filter.decision.to_ascii_lowercase(),
        actor: filter.actor.to_owned(),
        action: filter.action.to_owned(),
        trace_id: filter.trace_id.to_owned(),
        total_count: u64::try_from(filter.total_count).unwrap_or(0),
        shown_count: u64::try_from(records.len()).unwrap_or(0),
        allow_count,
        deny_count,
        revoked_count,
        trace_count: u64::try_from(unique_traces.len()).unwrap_or(0),
        latest_seq,
        json_url,
        csv_url,
        fragment_base: format!("/api/audit/fragments/ledger?principal={encoded_p}"),
        page_base: format!("/audit?principal={encoded_p}"),
    };

    (rows, st)
}

pub fn render_audit_ledger_fragment(
    records: &[AuditRecord],
    principal_slug: &str,
    filter: &AuditFilterView<'_>,
) -> String {
    let (rows, st) = build_audit_ledger_data(records, principal_slug, filter);
    crate::generated::audit_views::render_ledger_region_html(rows, st)
}

pub fn render_audit_body(
    allowed: bool,
    denial_reason: &str,
    records: &[AuditRecord],
    principal_slug: &str,
    filter: &AuditFilterView<'_>,
    brand: &PortalBrand,
    dev_principals: &[DevPrincipalSpec],
) -> String {
    if !allowed {
        return render_restricted_card(
            "/audit",
            principal_slug,
            brand,
            dev_principals,
            "Access Restricted — Immutable Audit Ledger",
            denial_reason,
            " role to inspect the immutable audit ledger.",
        );
    }

    let (rows, st) = build_audit_ledger_data(records, principal_slug, filter);
    crate::generated::audit_views::render_audit_console_page_html(rows, st)
}

pub fn render_ops_body(
    allowed: bool,
    denial_reason: &str,
    principal_slug: &str,
    brand: &PortalBrand,
    dev_principals: &[DevPrincipalSpec],
) -> String {
    if !allowed {
        return render_restricted_card(
            "/ops",
            principal_slug,
            brand,
            dev_principals,
            "Access Restricted — Live Ops & JWKS Console",
            denial_reason,
            " role to inspect live Prometheus metrics and rotate Ed25519 OIDC signing keys.",
        );
    }

    let home = if brand.home_path.is_empty() {
        "/workspace"
    } else {
        brand.home_path.as_str()
    };

    crate::generated::ops_views::render_ops_console_html(
        crate::generated::ops_views::OpsConsoleModel {
            principal_slug: principal_slug.to_owned(),
            home_path: home.to_owned(),
        },
    )
}

#[derive(Debug, Clone)]
pub struct PolicySliceView {
    pub slice_id: String,
    pub policy_count: usize,
    pub policy_ids: Vec<String>,
    pub raw_cedar: String,
}

fn build_staged_policy_draft_banner_model(
    principal_slug: &str,
    staged_drafts: &[StagedPolicyDraft],
    active_draft: Option<&StagedPolicyDraft>,
) -> Option<crate::generated::governance_views::StagedDraftBannerModel> {
    let draft = active_draft?;
    let p_q = percent_encode_query(principal_slug);
    let ver_suffix = if draft.contract_version.trim().is_empty() {
        String::new()
    } else {
        format!(" v{}", draft.contract_version.trim())
    };
    let contract_label = if draft.contract_id.trim().is_empty() {
        "unspecified".to_owned()
    } else {
        draft.contract_id.trim().to_owned()
    };
    let findings_pill_class = if draft.critical_findings > 0 {
        "pill pill-danger mono"
    } else {
        "pill pill-warning mono"
    };
    let findings_label = format!(
        "{} critical finding{}",
        draft.critical_findings,
        if draft.critical_findings == 1 { "" } else { "s" }
    );
    let dataset_id = draft.dataset_id.trim().to_owned();
    let contract_href = if dataset_id.is_empty() {
        String::new()
    } else {
        format!("/catalog/{dataset_id}?tab=contract&principal={p_q}")
    };
    let other_drafts = staged_drafts
        .iter()
        .map(|item| crate::generated::governance_views::StagedDraftLink {
            slice_id: item.slice_id.clone(),
            href: format!(
                "/policies?principal={p_q}&draft_slice={}",
                percent_encode_query(&item.slice_id)
            ),
            critical_findings: item.critical_findings as u64,
            is_current: item.slice_id == draft.slice_id,
        })
        .collect();

    Some(crate::generated::governance_views::StagedDraftBannerModel {
        slice_id: draft.slice_id.clone(),
        contract_id: draft.contract_id.clone(),
        contract_label,
        ver_suffix,
        dataset_id,
        findings_pill_class: findings_pill_class.to_owned(),
        findings_label,
        summary: draft.summary.trim().to_owned(),
        contract_href,
        other_drafts,
    })
}

fn empty_staged_draft_banner_model() -> crate::generated::governance_views::StagedDraftBannerModel {
    crate::generated::governance_views::StagedDraftBannerModel {
        slice_id: String::new(),
        contract_id: String::new(),
        contract_label: String::new(),
        ver_suffix: String::new(),
        dataset_id: String::new(),
        findings_pill_class: String::new(),
        findings_label: String::new(),
        summary: String::new(),
        contract_href: String::new(),
        other_drafts: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_policies_body(
    allowed: bool,
    denial_reason: &str,
    principal_slug: &str,
    slices: &[PolicySliceView],
    staged_drafts: &[StagedPolicyDraft],
    active_draft: Option<&StagedPolicyDraft>,
    brand: &PortalBrand,
    dev_principals: &[DevPrincipalSpec],
    shell_config: &serde_json::Value,
) -> String {
    use crate::generated::governance_views::{
        PoliciesConsoleModel, PolicySliceCard, PresetButtonItem, SelectOptItem,
        render_policies_console_html,
    };

    if !allowed {
        return render_restricted_card(
            "/policies",
            principal_slug,
            brand,
            dev_principals,
            "Access Restricted — Cedar Policy Playground",
            denial_reason,
            " role to inspect Cedar policies and run What-If simulations.",
        );
    }

    let preferred_draft_slice = active_draft.map(|d| d.slice_id.as_str()).or_else(|| {
        shell_config
            .get("draftSliceId")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
    });

    let total_policies: usize = slices.iter().map(|s| s.policy_count).sum();
    let mut draft_slice_options = Vec::with_capacity(slices.len() + 1);
    let mut default_draft_cedar = String::new();
    let mut matched_selected_slice = false;
    let roc_slices: Vec<PolicySliceCard> = slices
        .iter()
        .map(|s| {
            let is_selected = preferred_draft_slice.is_some_and(|pref| pref == s.slice_id);
            if is_selected {
                matched_selected_slice = true;
                default_draft_cedar.clone_from(&s.raw_cedar);
            }
            draft_slice_options.push(SelectOptItem {
                value: s.slice_id.clone(),
                label: format!("{} ({} rules)", s.slice_id, s.policy_count),
                selected: is_selected,
            });
            PolicySliceCard {
                slice_id: s.slice_id.clone(),
                policy_count: u64::try_from(s.policy_count).unwrap_or(0),
                policy_ids: s.policy_ids.clone(),
                raw_cedar: s.raw_cedar.clone(),
            }
        })
        .collect();
    if let Some(draft) = active_draft {
        if !matched_selected_slice && !draft.slice_id.trim().is_empty() {
            let sid = draft.slice_id.trim().to_owned();
            draft_slice_options.push(SelectOptItem {
                label: format!("{sid} (staged draft)"),
                value: sid,
                selected: true,
            });
        }
        default_draft_cedar.clone_from(&draft.draft_cedar);
    } else if default_draft_cedar.is_empty()
        && let Some(first) = slices.first()
    {
        default_draft_cedar.clone_from(&first.raw_cedar);
    }

    let staged_draft_opt =
        build_staged_policy_draft_banner_model(principal_slug, staged_drafts, active_draft);
    let has_staged_draft = staged_draft_opt.is_some();
    let staged_draft = staged_draft_opt.unwrap_or_else(empty_staged_draft_banner_model);

    let mut sim_presets = Vec::new();
    let mut default_action = "Action::QueryPaged".to_owned();
    let mut default_resource = slices
        .first()
        .map_or_else(|| "portal.default".to_owned(), |s| format!("{}.default", s.slice_id));
    let mut default_columns = String::new();
    let mut default_sim_principal = principal_slug.to_owned();

    if let Some(presets) = shell_config
        .get("policyPresets")
        .and_then(serde_json::Value::as_object)
    {
        let mut first_preset = true;
        for (preset_id, preset) in presets {
            if matches!(
                preset_id.as_str(),
                "draftRemoveRuleRegex" | "draftSliceId" | "draftExposePreset"
            ) || !preset.is_object()
            {
                continue;
            }
            let label = preset
                .get("label")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(preset_id.as_str())
                .to_owned();
            sim_presets.push(PresetButtonItem {
                id: preset_id.clone(),
                label,
            });
            if first_preset {
                first_preset = false;
                if let Some(a) = preset.get("action").and_then(serde_json::Value::as_str) {
                    a.clone_into(&mut default_action);
                }
                if let Some(r) = preset.get("resource").and_then(serde_json::Value::as_str) {
                    r.clone_into(&mut default_resource);
                }
                if let Some(p) = preset.get("principal").and_then(serde_json::Value::as_str) {
                    p.clone_into(&mut default_sim_principal);
                }
                if let Some(cols) = preset.get("columns") {
                    if let Some(s) = cols.as_str() {
                        s.clone_into(&mut default_columns);
                    } else if let Some(arr) = cols.as_array() {
                        default_columns = arr
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",");
                    }
                }
            }
        }
    }
    if let Some(draft) = active_draft
        && !draft.dataset_id.trim().is_empty()
    {
        draft.dataset_id.trim().clone_into(&mut default_resource);
    }

    let sim_principal_options = if dev_principals.is_empty() {
        vec![SelectOptItem {
            value: principal_slug.to_owned(),
            label: principal_slug.to_owned(),
            selected: true,
        }]
    } else {
        dev_principals
            .iter()
            .map(|spec| SelectOptItem {
                value: spec.slug.clone(),
                label: spec.label.clone(),
                selected: spec.slug.eq_ignore_ascii_case(&default_sim_principal),
            })
            .collect()
    };

    render_policies_console_html(PoliciesConsoleModel {
        principal_slug: principal_slug.to_owned(),
        total_policies: u64::try_from(total_policies).unwrap_or(0),
        slice_count: u64::try_from(slices.len()).unwrap_or(0),
        has_staged_draft,
        staged_draft,
        sim_presets,
        sim_principal_options,
        default_action,
        default_resource,
        default_columns,
        draft_slice_options,
        default_draft_cedar,
        slices: roc_slices,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn render_agents_body(
    allowed: bool,
    denial_reason: &str,
    principal_slug: &str,
    obo_revoked: bool,
    delegation_id: Option<&str>,
    brand: &PortalBrand,
    dev_principals: &[DevPrincipalSpec],
    mcp_tools: &[McpToolSpec],
    shell_config: &serde_json::Value,
) -> String {
    use crate::generated::governance_views::{
        AgentsConsoleModel, OboDelegationRow, PresetButtonItem, SelectOptItem,
        render_agents_console_html,
    };

    if !allowed {
        return render_restricted_card(
            "/agents",
            principal_slug,
            brand,
            dev_principals,
            "Access Restricted — AI Agents & MCP Governance",
            denial_reason,
            " role to manage OBO delegations and execute MCP JSON-RPC 2.0 probes.",
        );
    }

    let status_pill_cls = if obo_revoked {
        "pill pill-danger mono"
    } else {
        "pill pill-success mono"
    };
    let status_text = if obo_revoked {
        "REVOKED (KILL-SWITCH)"
    } else {
        "ACTIVE (SUBJECT ∩ AGENT)"
    };
    let toggle_label = if obo_revoked {
        "Restore Delegation"
    } else {
        "Revoke OBO (<1ms)"
    };
    let rev_str = if obo_revoked { "true" } else { "false" };

    let obo_specs: Vec<&DevPrincipalSpec> = dev_principals
        .iter()
        .filter(|spec| spec.resolved.principal.delegation_id().is_some())
        .collect();

    let mut obo_rows: Vec<OboDelegationRow> = obo_specs
        .iter()
        .filter_map(|spec| {
            if let portico_core::Principal::AgentOnBehalfOf {
                agent_id,
                subject,
                delegation_id: del,
                ..
            } = &spec.resolved.principal
            {
                Some(OboDelegationRow {
                    delegation_id: del.as_str().to_owned(),
                    agent_label: format!("agent:{}", agent_id.as_str()),
                    subject_label: subject.as_str().to_owned(),
                    role_badge: spec.resolved.role_badge.clone(),
                    status_pill_class: status_pill_cls.to_owned(),
                    status_text: status_text.to_owned(),
                    toggle_label: toggle_label.to_owned(),
                    revoked_str: rev_str.to_owned(),
                })
            } else {
                None
            }
        })
        .collect();
    if obo_rows.is_empty()
        && let Some(del) = delegation_id
    {
        obo_rows.push(OboDelegationRow {
            delegation_id: del.to_owned(),
            agent_label: "agent:obo".to_owned(),
            subject_label: "subject".to_owned(),
            role_badge: "subject ∩ agent".to_owned(),
            status_pill_class: status_pill_cls.to_owned(),
            status_text: status_text.to_owned(),
            toggle_label: toggle_label.to_owned(),
            revoked_str: rev_str.to_owned(),
        });
    }

    let primary_delegation = delegation_id
        .or_else(|| {
            obo_specs
                .first()
                .and_then(|s| s.resolved.principal.delegation_id())
                .map(portico_core::DelegationId::as_str)
        })
        .unwrap_or("")
        .to_owned();

    let mcp_presets: Vec<PresetButtonItem> = shell_config
        .get("mcpPresets")
        .and_then(serde_json::Value::as_object)
        .map(|presets| {
            presets
                .iter()
                .filter(|(_, preset)| preset.is_object())
                .map(|(preset_id, preset)| PresetButtonItem {
                    id: preset_id.clone(),
                    label: preset
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(preset_id.as_str())
                        .to_owned(),
                })
                .collect()
        })
        .unwrap_or_default();

    let mcp_principal_options = if dev_principals.is_empty() {
        vec![SelectOptItem {
            value: principal_slug.to_owned(),
            label: principal_slug.to_owned(),
            selected: true,
        }]
    } else {
        let default_agent = shell_config
            .get("defaultAgentPrincipal")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(principal_slug);
        dev_principals
            .iter()
            .map(|spec| SelectOptItem {
                value: spec.slug.clone(),
                label: spec.label.clone(),
                selected: spec.slug.eq_ignore_ascii_case(default_agent),
            })
            .collect()
    };

    let mcp_tool_options: Vec<SelectOptItem> = mcp_tools
        .iter()
        .map(|tool| SelectOptItem {
            value: tool.name.clone(),
            label: tool.name.clone(),
            selected: false,
        })
        .collect();

    let default_mcp_args = shell_config
        .get("devHarnessDefaults")
        .and_then(|d| d.get("mcpArgs"))
        .and_then(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| serde_json::to_string(v).ok())
        })
        .unwrap_or_else(|| "{}".to_owned());

    let (mcp_rows, mcp_catalog_state) = build_mcp_catalog_model(mcp_tools, principal_slug, "all", "");
    let total_mcp_tools = u64::try_from(
        mcp_tools.len() + crate::workflow_handlers::builtin_workflow_mcp_tool_descriptors().len(),
    )
    .unwrap_or(0);

    render_agents_console_html(AgentsConsoleModel {
        principal_slug: principal_slug.to_owned(),
        primary_delegation,
        obo_revoked,
        obo_rows,
        total_mcp_tools,
        mcp_presets,
        mcp_principal_options,
        mcp_tool_options,
        default_mcp_args,
        mcp_tools: mcp_rows,
        mcp_catalog_state,
    })
}


// ---------------------------------------------------------------------------
// Persona Landing Page & Workflow Instance Detail SSR Views
// ---------------------------------------------------------------------------

/// Cedar-authorized, SSR-hydrated portlet slot ready for persona landing page rendering.
#[derive(Debug, Clone)]
pub struct HydratedPersonaSlot {
    pub tile_id: String,
    pub widget_id: String,
    pub title: String,
    pub channel: String,
    pub cols: u8,
    pub attrs: BTreeMap<String, String>,
    pub widget: CatalogWidget,
    pub ssr_html: Option<String>,
}

/// Complete immutable view model for [`render_persona_home_body`].
pub struct PersonaHomeRenderContext<'a> {
    pub choice: &'a ResolvedPersonaChoice,
    pub spec: &'a PersonaExperienceSpec,
    pub resolved: &'a ResolvedPrincipal,
    pub inbox_tasks_by_section: &'a BTreeMap<usize, Vec<WorkflowTaskView>>,
    pub portlets_by_section: &'a BTreeMap<usize, Vec<HydratedPersonaSlot>>,
    pub widget_catalog: &'a [CatalogWidget],
    pub custom_tabs: &'a [crate::handlers::CustomHomeTabRecord],
    pub active_tab: Option<&'a str>,
    pub now_unix: u64,
    pub can_tick_timers: bool,
    pub scope_href: Option<String>,
}

fn append_principal_query(route: &str, principal_slug: &str) -> String {
    if route.contains("principal=") {
        route.to_owned()
    } else if route.contains('?') {
        format!("{route}&principal={principal_slug}")
    } else {
        format!("{route}?principal={principal_slug}")
    }
}

fn append_principal_and_tenant_query(route: &str, principal_slug: &str, tenant_id: &str) -> String {
    let tenant = crate::request_context::TenantId::normalize(Some(tenant_id));
    crate::request_context::PortalHref::new(route, principal_slug, &tenant).into_string()
}

fn format_duration_compact(abs_secs: u64) -> String {
    let days = abs_secs / crate::constants::SECS_PER_DAY;
    let hours = (abs_secs % crate::constants::SECS_PER_DAY) / crate::constants::SECS_PER_HOUR;
    let mins = (abs_secs % crate::constants::SECS_PER_HOUR) / crate::constants::SECS_PER_MINUTE;
    let secs = abs_secs % crate::constants::SECS_PER_MINUTE;
    if days > 0 {
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        format!("{secs}s")
    }
}

fn format_sla_countdown(due_unix: u64, now_unix: u64) -> (&'static str, String) {
    if due_unix <= now_unix {
        let overdue = now_unix.saturating_sub(due_unix);
        if overdue == 0 {
            (" is-overdue", "Due now".to_owned())
        } else {
            (
                " is-overdue",
                format!("Overdue by {}", format_duration_compact(overdue)),
            )
        }
    } else {
        let left = due_unix.saturating_sub(now_unix);
        let cls = if left <= 7_200 { " is-urgent" } else { "" };
        (cls, format!("{} left", format_duration_compact(left)))
    }
}

fn action_button_tone_class(tone: &str) -> &'static str {
    match tone.trim().to_ascii_lowercase().as_str() {
        "primary" => "btn btn-sm btn-primary",
        "danger" | "critical" => "btn btn-sm btn-danger",
        _ => "btn btn-sm",
    }
}

fn build_roc_inbox_task_row(
    tv: &WorkflowTaskView,
    principal_slug: &str,
    tenant_id: &str,
    read_only: bool,
    now_unix: u64,
) -> crate::generated::workflow_views::InboxTaskRow {
    let task = &tv.task;
    let status_str = task.status.as_str();
    let kind_str = task.kind.as_str();
    let is_escalated = task.escalation_tier > 0 || task.status == TaskStatus::Escalated;

    let (due_at_unix, sla_urgency_class, sla_label) = task.due_at_unix.map_or_else(
        || (0u64, String::new(), String::new()),
        |due| {
            let (urg, lbl) = format_sla_countdown(due, now_unix);
            (due, urg.to_owned(), lbl)
        },
    );

    let escalation_label = if is_escalated {
        if task.escalation_tier > 0 {
            format!("Escalated · T{}", task.escalation_tier)
        } else {
            "Escalated".to_owned()
        }
    } else {
        String::new()
    };

    let assignee_label = if let Some(ref claimed) = task.claimed_by {
        format!("claimed by {}", claimed.as_str())
    } else if let Some(ref user) = task.assignee_user {
        format!("user: {}", user.as_str())
    } else if let Some(ref role) = task.assignee_role {
        format!("role: {}", role.as_str())
    } else {
        "unassigned".to_owned()
    };

    let status_pill = match task.status {
        TaskStatus::Completed => "pill-success",
        TaskStatus::Escalated | TaskStatus::Expired => "pill-danger",
        TaskStatus::Claimed => "pill-info",
        TaskStatus::Open => "pill-warning",
        TaskStatus::Cancelled => "",
    };

    let can_claim = !read_only && task.status.is_active() && task.claimed_by.is_none();
    let can_reassign = task.status.is_active();
    let primary_cta_label = if read_only || !task.status.is_active() {
        "Inspect"
    } else {
        "Review / Act"
    };
    let instance_href = append_principal_and_tenant_query(
        &format!("/workflows/{}", task.instance_id.as_str()),
        principal_slug,
        tenant_id,
    );
    let kind_label = kind_str.replace('_', " ");
    let scope_label = tv.domain_scope.label();
    let search_hay = format!(
        "{} {} {} {} {} {} {} {} {}",
        task.task_id.as_str(),
        task.instance_id.as_str(),
        task.step_id.as_str(),
        tv.def_title,
        task.title,
        kind_str,
        status_str,
        assignee_label,
        scope_label,
    )
    .to_ascii_lowercase();

    crate::generated::workflow_views::InboxTaskRow {
        task_id: task.task_id.as_str().to_owned(),
        instance_id: task.instance_id.as_str().to_owned(),
        step_id: task.step_id.as_str().to_owned(),
        def_title: tv.def_title.clone(),
        title: task.title.clone(),
        kind: kind_str.to_owned(),
        kind_label,
        status: status_str.to_owned(),
        status_lower: status_str.to_ascii_lowercase(),
        status_pill: status_pill.to_owned(),
        is_escalated,
        escalation_tier: u64::from(task.escalation_tier),
        escalation_label,
        due_at_unix,
        sla_urgency_class,
        sla_label,
        assignee_label,
        scope_label,
        instance_href,
        instance_version: tv.instance_version,
        primary_cta_label: primary_cta_label.to_owned(),
        can_claim,
        can_reassign,
        read_only,
        search_hay,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_workflow_inbox_fragment(
    section_idx: usize,
    title: &str,
    subtitle: &str,
    empty_message: &str,
    tasks: &[WorkflowTaskView],
    principal_slug: &str,
    tenant_id: &str,
    persona_id: &str,
    show_timer_tick: bool,
    read_only: bool,
    now_unix: u64,
    active_filter: &str,
    query: &str,
) -> String {
    use crate::generated::workflow_views::{InboxSectionState, render_inbox_section_html};

    let rows: Vec<_> = tasks
        .iter()
        .map(|tv| build_roc_inbox_task_row(tv, principal_slug, tenant_id, read_only, now_unix))
        .collect();
    let trimmed = query.trim().to_owned();
    let norm_filter = if active_filter.trim().is_empty() {
        "all".to_owned()
    } else {
        active_filter.trim().to_ascii_lowercase()
    };
    let fragment_base = format!(
        "/api/workflows/fragments/inbox?principal={}&tenant={}&persona={}&section={section_idx}",
        percent_encode_query(principal_slug),
        percent_encode_query(tenant_id),
        percent_encode_query(persona_id),
    );
    let st = InboxSectionState {
        section_id: format!("portico-wf-inbox-{section_idx}"),
        heading_id: format!("portico-persona-sec-{section_idx}"),
        title: title.to_owned(),
        subtitle: subtitle.to_owned(),
        empty_message: empty_message.to_owned(),
        active_filter: norm_filter,
        query_lower: trimmed.to_ascii_lowercase(),
        query: trimmed,
        show_timer_tick,
        read_only,
        fragment_base,
    };
    render_inbox_section_html(rows, st)
}

fn build_mcp_catalog_model(
    mcp_tools: &[McpToolSpec],
    principal_slug: &str,
    mode: &str,
    query: &str,
) -> (
    Vec<crate::generated::governance_views::McpToolRow>,
    crate::generated::governance_views::McpCatalogState,
) {
    use crate::generated::governance_views::{McpCatalogState, McpToolRow};

    let mut rows: Vec<McpToolRow> = mcp_tools
        .iter()
        .map(|t| {
            let search_hay =
                format!("{} {} {}", t.name, t.slice_id.as_str(), t.action.as_str())
                    .to_ascii_lowercase();
            McpToolRow {
                name: t.name.clone(),
                slice_id: t.slice_id.as_str().to_owned(),
                action: t.action.as_str().to_owned(),
                require_human_approval: t.require_human_approval,
                allow_autonomous: !t.require_human_approval
                    && matches!(t.kind, portico_kernel::McpToolKind::Query),
                search_hay,
            }
        })
        .collect();
    for builtin in crate::workflow_handlers::builtin_workflow_mcp_tool_descriptors() {
        let name = builtin
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        if name.is_empty() || rows.iter().any(|r| r.name == name) {
            continue;
        }
        let slice_id = builtin
            .get("slice_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("portico_workflows")
            .to_owned();
        let action = builtin
            .get("action")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let require_human_approval = builtin
            .get("require_human_approval")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let allow_autonomous = !require_human_approval
            && !builtin
                .get("mutating")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
        let search_hay = format!("{name} {slice_id} {action}").to_ascii_lowercase();
        rows.push(McpToolRow {
            name,
            slice_id,
            action,
            require_human_approval,
            allow_autonomous,
            search_hay,
        });
    }
    let trimmed = query.trim().to_owned();
    let norm_mode = if mode.trim().is_empty() {
        "all".to_owned()
    } else {
        mode.trim().to_ascii_lowercase()
    };
    let st = McpCatalogState {
        mode: norm_mode,
        query_lower: trimmed.to_ascii_lowercase(),
        query: trimmed,
        fragment_base: format!(
            "/api/agents/fragments/catalog?principal={}",
            percent_encode_query(principal_slug),
        ),
    };
    (rows, st)
}

pub fn render_mcp_catalog_fragment(
    mcp_tools: &[McpToolSpec],
    principal_slug: &str,
    mode: &str,
    query: &str,
) -> String {
    let (rows, st) = build_mcp_catalog_model(mcp_tools, principal_slug, mode, query);
    crate::generated::governance_views::render_mcp_catalog_region_html(rows, st)
}

pub fn render_policy_proposals_fragment(
    proposals: &[crate::handlers::PolicyProposal],
    dev_principals: &[DevPrincipalSpec],
) -> String {
    use crate::generated::governance_views::{
        PolicyProposalRow, render_policy_proposals_tbody_html,
    };

    let governors: Vec<&str> = dev_principals
        .iter()
        .filter(|spec| {
            spec.resolved
                .subject_roles
                .iter()
                .any(|r| r.as_str() == "data_governor" || r.as_str() == "enterprise_data_governor")
        })
        .map(|spec| spec.slug.as_str())
        .collect();

    let rows: Vec<PolicyProposalRow> = proposals
        .iter()
        .map(|p| {
            let second_gov = governors
                .iter()
                .copied()
                .find(|g| !g.eq_ignore_ascii_case(&p.proposer))
                .unwrap_or("governor_two")
                .to_owned();
            PolicyProposalRow {
                id: p.id.clone(),
                slice_id: p.slice_id.clone(),
                policy_count: u64::try_from(p.policy_count).unwrap_or(0),
                proposer: p.proposer.clone(),
                second_governor: second_gov,
                status: p.status.clone(),
                applied_generation: p.applied_generation.unwrap_or(0),
                approved_by: p.approved_by.clone().unwrap_or_default(),
                rejected_by: p.rejected_by.clone().unwrap_or_default(),
                rolled_back_by: p.rolled_back_by.clone().unwrap_or_default(),
            }
        })
        .collect();
    render_policy_proposals_tbody_html(rows)
}

pub fn render_ops_canary_fragment(widgets: &[crate::handlers::CanaryWidgetEntry]) -> String {
    use crate::generated::ops_views::{CanaryWidgetRow, render_canary_tbody_html};

    let rows: Vec<CanaryWidgetRow> = widgets
        .iter()
        .map(|w| CanaryWidgetRow {
            widget_id: w.widget_id.clone(),
            slice_id: w.slice_id.clone(),
            is_canary: w.active_ring == "canary",
            canary_percent: u64::from(w.canary_percent),
            stable_version: w.stable_version.clone(),
            canary_version: w.canary_version.clone(),
            canary_errors: w.canary_errors,
            auto_rollback_threshold: w.auto_rollback_threshold,
            rollback_count: w.rollback_count,
        })
        .collect();
    render_canary_tbody_html(rows)
}

pub fn render_ops_otlp_fragment(spans: &[portico_kernel::OtlpSpan], principal_slug: &str) -> String {
    use crate::generated::ops_views::{OtlpSpanRow, render_otlp_tbody_html};

    let encoded_p = percent_encode_query(principal_slug);
    let rows: Vec<OtlpSpanRow> = spans
        .iter()
        .rev()
        .take(crate::constants::MAX_OTLP_SPANS_DISPLAY)
        .map(|sp| {
            let is_err = sp.status_code >= 400;
            let trace_short: String = sp
                .trace_id
                .chars()
                .take(crate::constants::TRACE_ID_SHORT_LEN)
                .collect();
            let audit_trace_href = if sp.trace_id.is_empty() {
                String::new()
            } else {
                format!(
                    "/audit?principal={encoded_p}&trace_id={}",
                    percent_encode_query(&sp.trace_id)
                )
            };
            OtlpSpanRow {
                span_id: sp.span_id.clone(),
                operation: format!("{} {}", sp.method, sp.path),
                status_label: format!("{}", sp.status_code),
                status_pill_class: if is_err {
                    "pill-danger".to_owned()
                } else {
                    "pill-success".to_owned()
                },
                duration_ms: format!("{:.1}", sp.duration_ms),
                tenant_id: sp
                    .tenant_id
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
                trace_id: sp.trace_id.clone(),
                trace_short,
                audit_trace_href,
            }
        })
        .collect();
    render_otlp_tbody_html(rows)
}

pub fn render_audit_trace_fragment(records: &[AuditRecord]) -> String {
    use crate::generated::audit_views::{TraceHopRow, render_trace_hops_html};

    let hops: Vec<TraceHopRow> = records
        .iter()
        .enumerate()
        .map(|(idx, rec)| {
            let decision_pill = match rec.decision {
                AuditDecision::Allow => "pill pill-success",
                AuditDecision::Deny => "pill pill-warning",
                AuditDecision::Revoked => "pill pill-danger",
            };
            let actor_label = match rec.delegation_id.as_deref().filter(|s| !s.is_empty()) {
                Some(del) => format!("{} (OBO {del})", rec.actor_id),
                None => rec.actor_id.clone(),
            };
            TraceHopRow {
                hop_num: u64::try_from(idx + 1).unwrap_or(1),
                sequence: rec.sequence,
                decision: rec.decision.as_str().to_owned(),
                decision_pill: decision_pill.to_owned(),
                action: rec.action.as_str().to_owned(),
                resource: rec.resource.clone(),
                actor_label,
                policies_csv: rec.policy_ids.join(", "),
                reason: rec.reason.clone(),
            }
        })
        .collect();
    render_trace_hops_html(hops)
}

pub fn render_ops_rum_fragment(rum_json: &serde_json::Value) -> String {
    use crate::generated::ops_views::{RumWidgetRow, render_rum_tbody_html};

    let rows: Vec<RumWidgetRow> = rum_json
        .get("widgets")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|w| {
                    let avg = w
                        .get("avg_mount_ms")
                        .and_then(serde_json::Value::as_f64)
                        .unwrap_or(0.0);
                    let pct_f = ((avg / 100.0) * 100.0).round().clamp(6.0, 100.0);
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let bar_pct = pct_f as u64;
                    let bar_class = if avg >= 80.0 {
                        "is-high"
                    } else if avg >= 20.0 {
                        "is-med"
                    } else {
                        ""
                    };
                    let mounts = w
                        .get("mounts")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    RumWidgetRow {
                        widget_id: w
                            .get("widget_id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        mounts,
                        avg_mount_ms: format!("{avg:.1}"),
                        bar_pct,
                        bar_class: bar_class.to_owned(),
                        p95_mount_ms: format!(
                            "{:.1}",
                            w.get("p95_mount_ms")
                                .and_then(serde_json::Value::as_f64)
                                .unwrap_or(0.0)
                        ),
                        max_mount_ms: format!(
                            "{:.1}",
                            w.get("max_mount_ms")
                                .and_then(serde_json::Value::as_f64)
                                .unwrap_or(0.0)
                        ),
                        impressions: w
                            .get("impressions")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(mounts),
                        removals: w
                            .get("removals")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0),
                        errors: w
                            .get("errors")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0),
                        long_tasks: w
                            .get("long_tasks")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    render_rum_tbody_html(rows)
}

pub fn render_ops_jwks_fragment(jwks_json: &serde_json::Value) -> String {
    use crate::generated::ops_views::{JwksKeyRow, render_jwks_tbody_html};

    let rows: Vec<JwksKeyRow> = jwks_json
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|k| {
                    let kty = k
                        .get("kty")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let crv = k
                        .get("crv")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let key_type = if crv.is_empty() {
                        kty.to_owned()
                    } else {
                        format!("{kty} / {crv}")
                    };
                    JwksKeyRow {
                        kid: k
                            .get("kid")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        key_type,
                        alg: k
                            .get("alg")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        active: k
                            .get("active")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false),
                        public_x: k
                            .get("x")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    render_jwks_tbody_html(rows)
}

pub fn render_ops_backends_fragment(backends: &[&portico_kernel::AdapterStatus]) -> String {
    use crate::generated::ops_views::{BackendPillRow, render_backends_html};

    let rows: Vec<BackendPillRow> = backends
        .iter()
        .map(|b| BackendPillRow {
            store: b.store.to_owned(),
            driver: b.driver.to_owned(),
            healthy: b.healthy,
        })
        .collect();
    render_backends_html(rows)
}

pub fn render_ops_wf_role_load_fragment(wf_metrics_json: &serde_json::Value) -> String {
    use crate::generated::ops_views::{RoleLoadRow, render_role_load_tbody_html};

    let raw = wf_metrics_json
        .get("role_load")
        .and_then(serde_json::Value::as_array);
    let max_open = raw.map_or(1, |arr| {
        arr.iter()
            .map(|r| {
                let o = r
                    .get("open_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let e = r
                    .get("escalated_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                o.max(e)
            })
            .max()
            .unwrap_or(1)
            .max(1)
    });
    let rows: Vec<RoleLoadRow> = raw
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    let open_count = r
                        .get("open_count")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let escalated_count = r
                        .get("escalated_count")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let bar_pct = if open_count > 0 {
                        (open_count.saturating_mul(100) / max_open).clamp(8, 100)
                    } else {
                        0
                    };
                    RoleLoadRow {
                        role: r
                            .get("role")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("unassigned")
                            .to_owned(),
                        open_count,
                        escalated_count,
                        bar_pct,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    render_role_load_tbody_html(rows)
}

pub fn render_ops_wf_bottlenecks_fragment(wf_metrics_json: &serde_json::Value) -> String {
    use crate::generated::ops_views::{BottleneckStepRow, render_bottlenecks_tbody_html};

    let raw = wf_metrics_json
        .get("bottleneck_steps")
        .and_then(serde_json::Value::as_array);
    let max_active = raw.map_or(1, |arr| {
        arr.iter()
            .map(|s| {
                let a = s
                    .get("active_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let e = s
                    .get("escalated_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                a.max(e)
            })
            .max()
            .unwrap_or(1)
            .max(1)
    });
    let rows: Vec<BottleneckStepRow> = raw
        .map(|arr| {
            arr.iter()
                .map(|s| {
                    let active_count = s
                        .get("active_count")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let escalated_count = s
                        .get("escalated_count")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let bar_pct = if active_count > 0 {
                        (active_count.saturating_mul(100) / max_active).clamp(8, 100)
                    } else {
                        0
                    };
                    BottleneckStepRow {
                        step_id: s
                            .get("step_id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("-")
                            .to_owned(),
                        def_id: s
                            .get("def_id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        active_count,
                        escalated_count,
                        bar_pct,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    render_bottlenecks_tbody_html(rows)
}

pub fn render_ops_waiting_fragment(
    notifications: &[serde_json::Value],
    principal_slug: &str,
    default_route: &str,
) -> String {
    use crate::generated::governance_views::{NotificationItemRow, render_waiting_rail_html};

    let rows: Vec<NotificationItemRow> = notifications
        .iter()
        .take(6)
        .map(|it| {
            let sev = it
                .get("severity")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("info");
            let severity_pill = match sev {
                "danger" | "critical" => "pill-danger",
                "warning" => "pill-warning",
                _ => "pill-success",
            };
            let actionable = it
                .get("actionable")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let route = it
                .get("route")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_route);
            let href = append_principal_query(route, principal_slug);
            NotificationItemRow {
                id: it
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("notif")
                    .to_owned(),
                severity_pill: severity_pill.to_owned(),
                severity_label: if actionable { "ACT" } else { "INFO" }.to_owned(),
                category: it
                    .get("category")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("governance")
                    .to_ascii_uppercase(),
                title: it
                    .get("title")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                body: it
                    .get("body")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                href,
                time_label: String::new(),
            }
        })
        .collect();
    render_waiting_rail_html(rows)
}

pub fn render_ops_slot_health_fragment(slot_health_json: &serde_json::Value) -> String {
    use crate::generated::ops_views::{SlotHealthRow, render_slot_health_tbody_html};

    let rows: Vec<SlotHealthRow> = slot_health_json
        .get("slots")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|s| {
                    let state = s
                        .get("state")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("healthy");
                    let pill = match state {
                        "failed" => "pill-danger",
                        "degraded" => "pill-warning",
                        "recovering" => "pill-info",
                        _ => "pill-success",
                    };
                    SlotHealthRow {
                        tile_id: s
                            .get("tile_id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        runtime: s
                            .get("runtime")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        state_upper: state.to_ascii_uppercase(),
                        state_pill_class: pill.to_owned(),
                        code: s
                            .get("code")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        message: s
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    render_slot_health_tbody_html(rows)
}

fn render_persona_portlet_slot(slot: &HydratedPersonaSlot, principal_slug: &str) -> String {
    let w = &slot.widget.spec;
    let slice_id = slot.widget.slice_id.as_str();
    let zoomable = if w.sizing.zoomable { "true" } else { "false" };
    let cols = slot
        .cols
        .clamp(crate::constants::GRID_MIN_COLS, crate::constants::GRID_MAX_COLS);
    let channel = if slot.channel.is_empty() {
        "default"
    } else {
        slot.channel.as_str()
    };

    match w.runtime {
        WidgetRuntime::RenderSlot => {
            let ssr_html = slot.ssr_html.as_deref().unwrap_or("");
            let sse_url = format!("/mfe/{slice_id}/sse");
            let sym = slot
                .attrs
                .get("symbol")
                .map_or("ALL", String::as_str);
            format!(
                r#"<portico-slot tile-id="{tile_id}" widget-id="{widget_id}" title="{title}" runtime="render-slot" zoomable="{zoomable}" channel="{channel}" style="--portico-cols: {cols}">
  <portico-render-slot src="{entry}" sse="{sse}" principal="{p}" symbol="{sym}" channel="{channel}" display-mode="compact">
    <template data-pt-ssr>{ssr_html}</template>
  </portico-render-slot>
</portico-slot>"#,
                tile_id = html_escape(&slot.tile_id),
                widget_id = html_escape(&slot.widget_id),
                title = html_escape(&slot.title),
                channel = html_escape(channel),
                entry = html_escape(&w.entry),
                sse = html_escape(&sse_url),
                p = html_escape(principal_slug),
                sym = html_escape(sym),
            )
        }
        WidgetRuntime::Iframe => {
            let sep = if w.entry.contains('?') { "&" } else { "?" };
            let sym = slot
                .attrs
                .get("symbol")
                .map_or("ALL", String::as_str);
            let iframe_src = format!("{}{sep}principal={principal_slug}&symbol={sym}", w.entry);
            crate::generated::persona_views::render_iframe_portlet_slot_html(
                crate::generated::persona_views::IframePortletSlotModel {
                    tile_id: slot.tile_id.clone(),
                    widget_id: slot.widget_id.clone(),
                    title: slot.title.clone(),
                    zoomable: zoomable.to_owned(),
                    channel: channel.to_owned(),
                    cols: u64::from(cols),
                    iframe_src,
                },
            )
        }
        WidgetRuntime::RocWc | WidgetRuntime::ScopedWc => {
            let mut attrs: Vec<crate::generated::persona_views::SlotAttrPair> = slot
                .attrs
                .iter()
                .filter_map(|(k, v)| {
                    let safe_k: String = k
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .collect();
                    (!safe_k.is_empty()).then(|| crate::generated::persona_views::SlotAttrPair {
                        name: safe_k,
                        value: v.clone(),
                    })
                })
                .collect();
            let has_key = |attrs: &[crate::generated::persona_views::SlotAttrPair], key: &str| {
                attrs.iter().any(|a| a.name == key)
            };
            if !has_key(&attrs, "principal") {
                attrs.push(crate::generated::persona_views::SlotAttrPair {
                    name: "principal".to_owned(),
                    value: principal_slug.to_owned(),
                });
            }
            if !has_key(&attrs, "channel") {
                attrs.push(crate::generated::persona_views::SlotAttrPair {
                    name: "channel".to_owned(),
                    value: channel.to_owned(),
                });
            }
            if !has_key(&attrs, "api-base") {
                attrs.push(crate::generated::persona_views::SlotAttrPair {
                    name: "api-base".to_owned(),
                    value: String::new(),
                });
            }
            if !has_key(&attrs, "display-mode") {
                attrs.push(crate::generated::persona_views::SlotAttrPair {
                    name: "display-mode".to_owned(),
                    value: "compact".to_owned(),
                });
            }
            crate::generated::persona_views::render_wc_portlet_slot_html(
                crate::generated::persona_views::WcPortletSlotModel {
                    tile_id: slot.tile_id.clone(),
                    widget_id: slot.widget_id.clone(),
                    title: slot.title.clone(),
                    runtime: w.runtime.as_str().to_owned(),
                    zoomable: zoomable.to_owned(),
                    channel: channel.to_owned(),
                    cols: u64::from(cols),
                    tag: w.tag.as_str().to_owned(),
                    attrs,
                },
            )
        }
    }
}

/// Renders a complete, WCAG 2.2 AA persona landing page body covering the persona hero bar
/// and all six [`PersonaSectionSpec`] variants.
pub fn render_persona_home_body(ctx: &PersonaHomeRenderContext<'_>) -> String {
    let principal_slug = ctx.resolved.principal_slug.as_str();
    let portal_href = |route: &str| {
        crate::request_context::PortalHref::for_resolved(ctx.resolved, route).into_string()
    };
    let active_id = ctx.choice.active.id.as_str();

    let scope_href = ctx
        .scope_href
        .as_deref()
        .map(&portal_href)
        .unwrap_or_default();

    let hero_html = crate::generated::persona_views::render_persona_hero_html(
        crate::generated::persona_views::PersonaHeroModel {
            short_label: ctx.choice.active.short_label.clone(),
            scope_label: ctx.spec.scope_label.clone(),
            scope_href,
            label: ctx.choice.active.label.clone(),
            tagline: ctx.choice.active.tagline.clone(),
            principal_name: ctx.resolved.display_name.clone(),
            quick_actions: ctx
                .spec
                .quick_actions
                .iter()
                .map(|action| crate::generated::persona_views::PersonaQuickAction {
                    tone_class: action_button_tone_class(&action.tone).to_owned(),
                    label: action.label.clone(),
                    start_workflow_def_id: action.start_workflow_def_id.clone().unwrap_or_default(),
                    href: action
                        .href
                        .as_deref()
                        .map(|h| {
                            if h.starts_with('#') {
                                h.to_owned()
                            } else {
                                portal_href(h)
                            }
                        })
                        .unwrap_or_default(),
                    read_only: ctx.resolved.read_only,
                })
                .collect(),
            switchers: ctx
                .choice
                .eligible
                .iter()
                .map(|meta| crate::generated::persona_views::PersonaSwitchPill {
                    persona_id: meta.id.as_str().to_owned(),
                    short_label: meta.short_label.clone(),
                    is_active: meta.id == ctx.choice.active.id,
                })
                .collect(),
        },
    );

    let mut sections_html = String::new();
    for (idx, section) in ctx.spec.sections.iter().enumerate() {
        let heading_id = format!("portico-persona-sec-{idx}");
        match section {
            PersonaSectionSpec::KpiStrip {
                title,
                subtitle,
                cards,
            } => {
                sections_html.push_str(
                    &crate::generated::persona_views::render_kpi_strip_section_html(
                        crate::generated::persona_views::KpiStripSectionModel {
                            heading_id,
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            cards: cards
                                .iter()
                                .map(|card| crate::generated::persona_views::KpiCardModel {
                                    tone: card.tone.as_str().to_owned(),
                                    tone_class: card.tone.pill_class().to_owned(),
                                    label: card.label.clone(),
                                    delta: card.delta.clone(),
                                    value: card.value.clone(),
                                    help_text: card.help_text.clone(),
                                    drill_down_href: card
                                        .drill_down_route
                                        .as_deref()
                                        .map(&portal_href)
                                        .unwrap_or_default(),
                                })
                                .collect(),
                        },
                    ),
                );
            }
            PersonaSectionSpec::HealthMatrix {
                title,
                subtitle,
                columns,
                rows,
            } => {
                sections_html.push_str(
                    &crate::generated::persona_views::render_health_matrix_section_html(
                        crate::generated::persona_views::HealthMatrixSectionModel {
                            heading_id,
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            columns: columns.clone(),
                            rows: rows
                                .iter()
                                .map(|row| crate::generated::persona_views::HealthRowModel {
                                    id: row.id.clone(),
                                    title: row.title.clone(),
                                    subtitle: row.subtitle.clone(),
                                    drill_down_href: row
                                        .drill_down_route
                                        .as_deref()
                                        .map(&portal_href)
                                        .unwrap_or_default(),
                                    row_tone: row.tone.as_str().to_owned(),
                                    row_class: row.tone.pill_class().to_owned(),
                                    cells: row
                                        .cells
                                        .iter()
                                        .map(|cell| {
                                            if let Some(pct) = cell.progress_pct {
                                                let fill_cls = cell.tone.map_or(
                                                    HealthTone::Healthy.pill_class(),
                                                    HealthTone::pill_class,
                                                );
                                                crate::generated::persona_views::HealthCellModel {
                                                    kind: "meter".to_owned(),
                                                    text: cell.text.clone(),
                                                    tone: String::new(),
                                                    tone_class: fill_cls.to_owned(),
                                                    progress_pct: u64::from(pct.min(100)),
                                                    href: String::new(),
                                                }
                                            } else if let Some(tone) = cell.tone {
                                                crate::generated::persona_views::HealthCellModel {
                                                    kind: "pill".to_owned(),
                                                    text: cell.text.clone(),
                                                    tone: tone.as_str().to_owned(),
                                                    tone_class: tone.pill_class().to_owned(),
                                                    progress_pct: 0,
                                                    href: String::new(),
                                                }
                                            } else if let Some(ref route) = cell.route {
                                                crate::generated::persona_views::HealthCellModel {
                                                    kind: "link".to_owned(),
                                                    text: cell.text.clone(),
                                                    tone: String::new(),
                                                    tone_class: String::new(),
                                                    progress_pct: 0,
                                                    href: portal_href(route),
                                                }
                                            } else {
                                                crate::generated::persona_views::HealthCellModel {
                                                    kind: "text".to_owned(),
                                                    text: cell.text.clone(),
                                                    tone: String::new(),
                                                    tone_class: String::new(),
                                                    progress_pct: 0,
                                                    href: String::new(),
                                                }
                                            }
                                        })
                                        .collect(),
                                })
                                .collect(),
                        },
                    ),
                );
            }
            PersonaSectionSpec::WorkflowInbox {
                title,
                subtitle,
                show_timer_tick,
                include_closed: _,
                empty_message,
            } => {
                let tasks = ctx
                    .inbox_tasks_by_section
                    .get(&idx)
                    .map_or(&[][..], Vec::as_slice);
                sections_html.push_str(&render_workflow_inbox_fragment(
                    idx,
                    title,
                    subtitle,
                    empty_message,
                    tasks,
                    principal_slug,
                    &ctx.resolved.tenant_id,
                    ctx.spec.meta.id.as_str(),
                    *show_timer_tick && ctx.can_tick_timers,
                    ctx.resolved.read_only,
                    ctx.now_unix,
                    "all",
                    "",
                ));
            }
            PersonaSectionSpec::LifecycleBoard {
                title,
                subtitle,
                lanes,
            } => {
                sections_html.push_str(
                    &crate::generated::persona_views::render_lifecycle_board_section_html(
                        crate::generated::persona_views::LifecycleBoardSectionModel {
                            heading_id,
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            lanes: lanes
                                .iter()
                                .map(|lane| crate::generated::persona_views::LifecycleLaneModel {
                                    id: lane.id.clone(),
                                    title: lane.title.clone(),
                                    subtitle: lane.subtitle.clone(),
                                    tone: lane.tone.as_str().to_owned(),
                                    tone_class: lane.tone.pill_class().to_owned(),
                                    items: lane
                                        .items
                                        .iter()
                                        .map(|item| {
                                            let action_label = if item
                                                .start_workflow_def_id
                                                .is_some()
                                            {
                                                item.action_label
                                                    .as_deref()
                                                    .unwrap_or("Start Workflow")
                                                    .to_owned()
                                            } else {
                                                item.action_label
                                                    .as_deref()
                                                    .unwrap_or("Open")
                                                    .to_owned()
                                            };
                                            crate::generated::persona_views::LifecycleItemModel {
                                                id: item.id.clone(),
                                                title: item.title.clone(),
                                                status_label: item.status_label.clone(),
                                                tone: item.tone.as_str().to_owned(),
                                                tone_class: item.tone.pill_class().to_owned(),
                                                version: item.version.clone(),
                                                runtime: item.runtime.clone(),
                                                badges: item.badges.clone(),
                                                metrics: item
                                                    .metrics
                                                    .iter()
                                                    .map(|(k, v)| {
                                                        crate::generated::persona_views::LifecycleMetric {
                                                            key: k.clone(),
                                                            value: v.clone(),
                                                        }
                                                    })
                                                    .collect(),
                                                start_workflow_def_id: item
                                                    .start_workflow_def_id
                                                    .clone()
                                                    .unwrap_or_default(),
                                                action_href: item
                                                    .action_route
                                                    .as_deref()
                                                    .map(&portal_href)
                                                    .unwrap_or_default(),
                                                action_label,
                                                read_only: ctx.resolved.read_only,
                                            }
                                        })
                                        .collect(),
                                })
                                .collect(),
                        },
                    ),
                );
            }
            PersonaSectionSpec::PortletGrid {
                title,
                subtitle,
                ..
            } => {
                let slots = ctx
                    .portlets_by_section
                    .get(&idx)
                    .map_or(&[][..], Vec::as_slice);
                let clone_tiles: Vec<serde_json::Value> = slots
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "tileId": s.tile_id,
                            "widgetId": s.widget_id,
                            "channel": if s.channel.is_empty() { "default" } else { s.channel.as_str() },
                            "cols": s.cols,
                        })
                    })
                    .collect();
                let clone_tiles_json =
                    serde_json::to_string(&clone_tiles).unwrap_or_else(|_| "[]".to_owned());
                let workspace_name = format!("persona-{active_id}");
                let header_html =
                    crate::generated::persona_views::render_portlet_grid_header_html(
                        crate::generated::persona_views::PortletGridHeaderModel {
                            heading_id: heading_id.clone(),
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            show_clone: !slots.is_empty(),
                            workspace_name,
                            clone_tiles_json,
                            read_only: ctx.resolved.read_only,
                        },
                    );
                let slots_html = if slots.is_empty() {
                    crate::generated::persona_views::render_portlet_empty_html(())
                } else {
                    slots.iter().fold(String::new(), |mut acc, slot| {
                        acc.push_str(&render_persona_portlet_slot(slot, principal_slug));
                        acc
                    })
                };

                let _ = write!(
                    sections_html,
                    r#"<section class="w-stack" aria-labelledby="{heading_id}" data-persona-section="portlet_grid">{header_html}<div class="portico-grid">{slots_html}</div></section>"#,
                );
            }
            PersonaSectionSpec::CalloutList {
                title,
                subtitle,
                items,
            } => {
                sections_html.push_str(
                    &crate::generated::persona_views::render_callout_list_section_html(
                        crate::generated::persona_views::CalloutListSectionModel {
                            heading_id,
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            items: items
                                .iter()
                                .map(|item| crate::generated::persona_views::CalloutItemModel {
                                    title: item.title.clone(),
                                    body: item.body.clone(),
                                    tone: item.tone.as_str().to_owned(),
                                    tone_class: item.tone.pill_class().to_owned(),
                                    href: item
                                        .route
                                        .as_deref()
                                        .map(&portal_href)
                                        .unwrap_or_default(),
                                })
                                .collect(),
                        },
                    ),
                );
            }
        }
    }

    let (catalog_buttons, catalog_json) = build_workspace_catalog_artifacts(ctx.widget_catalog);
    let active_tab_id = ctx
        .active_tab
        .map(str::trim)
        .filter(|req| !req.is_empty() && ctx.custom_tabs.iter().any(|t| t.id == *req))
        .unwrap_or(crate::constants::HOME_DEFAULT_TAB_ID);
    let overview_hidden_attr = if active_tab_id == crate::constants::HOME_DEFAULT_TAB_ID {
        ""
    } else {
        " hidden"
    };

    let home_chrome_model = crate::generated::persona_views::HomeWorkspaceChromeModel {
        role_label: ctx.choice.active.label.clone(),
        active_tab_id: active_tab_id.to_owned(),
        read_only: ctx.resolved.read_only,
        custom_tabs: ctx
            .custom_tabs
            .iter()
            .map(|t| crate::generated::persona_views::HomeCustomTabItem {
                tab_id: t.id.clone(),
                title: t.title.clone(),
                tile_count: t.tiles.len() as u64,
                is_active: t.id == active_tab_id,
            })
            .collect(),
        catalog_buttons,
        principal_slug: principal_slug.to_owned(),
    };
    let home_tablist_html =
        crate::generated::persona_views::render_home_tablist_html(home_chrome_model.clone());
    let home_custom_panel_html =
        crate::generated::persona_views::render_home_custom_panel_html(home_chrome_model);
    let home_tabs_state_json = json_script_safe(
        &serde_json::to_string(&serde_json::json!({
            "active_tab": active_tab_id,
            "default_tab_id": crate::constants::HOME_DEFAULT_TAB_ID,
            "read_only": ctx.resolved.read_only,
            "max_tabs": crate::constants::MAX_HOME_CUSTOM_TABS,
            "tabs": ctx.custom_tabs,
        }))
        .unwrap_or_else(|_| "{}".to_owned()),
    );

    format!(
        r#"<div class="w-stack" style="gap:16px;" data-screen="persona-home" data-persona-id="{active_id}" data-principal="{principal_esc}">{hero_html}{home_tablist_html}<section id="portico-home-panel-overview" class="w-stack" style="gap:18px;" role="tabpanel" aria-labelledby="portico-home-tab-overview" data-home-overview-panel="true"{overview_hidden_attr}>{sections_html}</section>{home_custom_panel_html}<script id="portico-widget-catalog" type="application/json">{catalog_json}</script><script id="portico-home-tabs-state" type="application/json">{home_tabs_state_json}</script></div>"#,
        active_id = html_escape(active_id),
        principal_esc = html_escape(principal_slug),
    )
}

fn svg_node_kind_pill(kind: &str) -> &'static str {
    match kind {
        "exclusive_branch" => "BRANCH",
        "parallel_fork" => "FORK",
        "sub_workflow_fork" => "SUB-WORKFLOW FORK · WAIT ALL",
        "approval" => "APPROVAL",
        "acknowledgement" => "ACK",
        "human_task" => "TASK",
        "service_task" => "SERVICE",
        "delay" => "DELAY",
        "terminal" => "TERMINAL",
        _ => "STEP",
    }
}

fn child_workflow_status_meta(status: WorkflowStatus) -> (&'static str, &'static str, &'static str) {
    match status {
        WorkflowStatus::Completed => ("COMPLETED ✓", "pill-success", "is-completed"),
        WorkflowStatus::Running | WorkflowStatus::Waiting | WorkflowStatus::Pending => {
            ("RUNNING", "pill-primary", "is-active")
        }
        WorkflowStatus::Rejected => ("REJECTED", "pill-danger", "is-rejected"),
        WorkflowStatus::Expired => ("EXPIRED", "pill-danger", "is-rejected"),
        WorkflowStatus::Cancelled => ("CANCELLED", "pill-warning", "is-rejected"),
    }
}

fn child_workflow_svg_status_label(status: WorkflowStatus) -> &'static str {
    match status {
        WorkflowStatus::Completed => "COMPLETED",
        WorkflowStatus::Running | WorkflowStatus::Waiting | WorkflowStatus::Pending => "ACTIVE",
        WorkflowStatus::Rejected => "REJECTED",
        WorkflowStatus::Expired => "EXPIRED",
        WorkflowStatus::Cancelled => "CANCELLED",
    }
}

fn bundle_progress_counts(links: &[ChildWorkflowLink]) -> (usize, usize) {
    let total = links.len();
    let done = links
        .iter()
        .filter(|c| c.status == WorkflowStatus::Completed)
        .count();
    (done, total)
}

fn build_change_bundle_card_model(
    view: &WorkflowInstanceView,
    principal_slug: &str,
    focused: bool,
) -> Option<crate::generated::workflow_views::ChangeBundleCard> {
    use crate::generated::workflow_views::{ChangeBundleCard, ChangeBundleChild};

    let snap = &view.snapshot;
    if snap.child_workflows.is_empty() {
        return None;
    }
    let iid = snap.instance_id.as_str();
    let status_str = snap.status.as_str();
    let is_active = snap.status.terminal_outcome().is_none();
    let (done, total) = bundle_progress_counts(&snap.child_workflows);
    let parent_href =
        append_principal_and_tenant_query(&format!("/workflows/{iid}"), principal_slug, &snap.tenant_id);
    let status_pill = match snap.status {
        WorkflowStatus::Completed => "pill-success",
        WorkflowStatus::Rejected | WorkflowStatus::Expired => "pill-danger",
        WorkflowStatus::Waiting | WorkflowStatus::Running => "pill-primary",
        WorkflowStatus::Pending | WorkflowStatus::Cancelled => "pill-warning",
    };

    let children: Vec<ChangeBundleChild> = snap
        .child_workflows
        .iter()
        .map(|link| {
            let (lbl, pill_cls, tone) = child_workflow_status_meta(link.status);
            let cid = link.child_instance_id.as_str();
            let child_href = append_principal_and_tenant_query(
                &format!("/workflows/{cid}"),
                principal_slug,
                &snap.tenant_id,
            );
            ChangeBundleChild {
                child_instance_id: cid.to_owned(),
                branch_id: link.branch_id.as_str().to_owned(),
                child_def_id: link.child_def_id.as_str().to_owned(),
                raw_status: link.status.as_str().to_owned(),
                status_label: lbl.to_owned(),
                status_pill: pill_cls.to_owned(),
                tone_class: tone.to_owned(),
                child_href,
            }
        })
        .collect();

    let search_hay = format!(
        "{} {} {} {} {} {}",
        iid,
        view.def_title,
        snap.def_id.as_str(),
        snap.initiator_id.as_str(),
        status_str,
        snap.child_workflows
            .iter()
            .map(|c| format!(
                "{} {} {}",
                c.branch_id.as_str(),
                c.child_def_id.as_str(),
                c.child_instance_id.as_str()
            ))
            .collect::<Vec<_>>()
            .join(" ")
    )
    .to_ascii_lowercase();

    Some(ChangeBundleCard {
        instance_id: iid.to_owned(),
        def_id: snap.def_id.as_str().to_owned(),
        def_title: view.def_title.clone(),
        def_version: u64::from(snap.def_version.get()),
        initiator_id: snap.initiator_id.as_str().to_owned(),
        scope_label: snap.domain_scope.label(),
        status: status_str.to_owned(),
        status_pill: status_pill.to_owned(),
        is_active,
        done_count: u64::try_from(done).unwrap_or(0),
        total_count: u64::try_from(total).unwrap_or(0),
        focused,
        parent_href,
        search_hay,
        children,
    })
}

fn empty_change_bundle_card() -> crate::generated::workflow_views::ChangeBundleCard {
    crate::generated::workflow_views::ChangeBundleCard {
        instance_id: String::new(),
        def_id: String::new(),
        def_title: String::new(),
        def_version: 0,
        initiator_id: String::new(),
        scope_label: String::new(),
        status: String::new(),
        status_pill: String::new(),
        is_active: false,
        done_count: 0,
        total_count: 0,
        focused: false,
        parent_href: String::new(),
        search_hay: String::new(),
        children: Vec::new(),
    }
}

fn build_child_parent_banner_model(
    child_view: &WorkflowInstanceView,
    parent_view: Option<&WorkflowInstanceView>,
    principal_slug: &str,
) -> Option<crate::generated::workflow_views::ChildParentBanner> {
    use crate::generated::workflow_views::{ChildParentBanner, SiblingBranchPill};

    let parent_id = child_view.snapshot.parent_instance_id.as_ref()?;
    let pid = parent_id.as_str();
    let current_id = child_view.snapshot.instance_id.as_str();
    let tenant_id = child_view.snapshot.tenant_id.as_str();
    let parent_href =
        append_principal_and_tenant_query(&format!("/workflows/{pid}"), principal_slug, tenant_id);

    let (done, total, siblings) = if let Some(pv) = parent_view {
        let (d, t) = bundle_progress_counts(&pv.snapshot.child_workflows);
        let sibs: Vec<SiblingBranchPill> = pv
            .snapshot
            .child_workflows
            .iter()
            .map(|link| {
                let (lbl, _, tone) = child_workflow_status_meta(link.status);
                let sid = link.child_instance_id.as_str();
                SiblingBranchPill {
                    instance_id: sid.to_owned(),
                    branch_id: link.branch_id.as_str().to_owned(),
                    status_label: lbl.to_owned(),
                    tone_class: tone.to_owned(),
                    href: append_principal_and_tenant_query(
                        &format!("/workflows/{sid}"),
                        principal_slug,
                        tenant_id,
                    ),
                    is_current: sid == current_id,
                }
            })
            .collect();
        (d, t, sibs)
    } else {
        let d = usize::from(child_view.snapshot.status == WorkflowStatus::Completed);
        (d, 1, Vec::new())
    };

    let branch_id = child_view
        .snapshot
        .parent_branch_id
        .as_ref()
        .map_or_else(String::new, |bid| bid.as_str().to_owned());

    Some(ChildParentBanner {
        parent_id: pid.to_owned(),
        parent_href,
        done_count: u64::try_from(done).unwrap_or(0),
        total_count: u64::try_from(total).unwrap_or(0),
        branch_id,
        siblings,
    })
}

fn empty_child_parent_banner() -> crate::generated::workflow_views::ChildParentBanner {
    crate::generated::workflow_views::ChildParentBanner {
        parent_id: String::new(),
        parent_href: String::new(),
        done_count: 0,
        total_count: 0,
        branch_id: String::new(),
        siblings: Vec::new(),
    }
}

fn truncate_svg_label(label: &str, max_chars: usize) -> String {
    let mut chars = label.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let shortened: String = prefix.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{shortened}…")
    } else {
        prefix
    }
}

/// Computes longest-path topological columns for a workflow DAG so sibling parallel branches
/// stack vertically in the same column and convergence steps align to the right of all inputs.
fn compute_dag_layers(nodes: &[portico_kernel::WorkflowNodeSummary]) -> (Vec<usize>, Vec<Vec<usize>>) {
    let n = nodes.len();
    let idx_by_id: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.step_id.as_str(), i))
        .collect();

    let adj: Vec<Vec<usize>> = nodes
        .iter()
        .enumerate()
        .map(|(u, node)| {
            node.next_steps
                .iter()
                .filter_map(|target| idx_by_id.get(target.as_str()).copied())
                .filter(|&v| v != u)
                .collect()
        })
        .collect();

    let mut in_degree = vec![0usize; n];
    for targets in &adj {
        for &v in targets {
            in_degree[v] += 1;
        }
    }

    let mut layers = vec![0usize; n];
    let mut queue: VecDeque<usize> = in_degree
        .iter()
        .enumerate()
        .filter_map(|(i, &deg)| (deg == 0).then_some(i))
        .collect();
    if queue.is_empty() && n > 0 {
        queue.push_back(0);
    }

    let mut visited = 0usize;
    while let Some(u) = queue.pop_front() {
        visited += 1;
        let next_layer = layers[u] + 1;
        for &v in &adj[u] {
            if next_layer > layers[v] {
                layers[v] = next_layer;
            }
            if in_degree[v] > 0 {
                in_degree[v] -= 1;
                if in_degree[v] == 0 {
                    queue.push_back(v);
                }
            }
        }
        if visited > n.saturating_mul(2) {
            break;
        }
    }

    (layers, adj)
}

/// Renders a pure-Rust, zero-dependency layered SVG DAG diagram for a live workflow instance,
/// supporting branching, `ParallelFork` vertical stacking, compound `SubWorkflowFork` boxes with
/// clickable child branch pills, smooth cubic Bézier edges, and live status/escalation styling
/// across Light, Dark, and High-Contrast themes.
pub fn render_workflow_instance_svg_dag(view: &WorkflowInstanceView) -> String {
    render_workflow_instance_svg_dag_with_principal(view, "")
}

/// Same as [`render_workflow_instance_svg_dag`], preserving `principal_slug` in clickable child
/// sub-workflow links rendered inside `SubWorkflowFork` compound nodes.
pub fn render_workflow_instance_svg_dag_with_principal(
    view: &WorkflowInstanceView,
    principal_slug: &str,
) -> String {
    build_workflow_svg_dag_model(view, principal_slug).map_or_else(
        || crate::generated::workflow_views::render_workflow_svg_dag_empty_html(()),
        crate::generated::workflow_views::render_workflow_svg_dag_html,
    )
}

fn build_workflow_svg_dag_model(
    view: &WorkflowInstanceView,
    principal_slug: &str,
) -> Option<crate::generated::workflow_views::SvgDagDiagram> {
    const BASE_NODE_W: usize = 196;
    const FORK_NODE_W: usize = 272;
    const BASE_NODE_H: usize = 74;
    const CHILD_PILL_H: usize = 28;
    const CHILD_PILL_GAP: usize = 6;
    const COL_GAP: usize = 64;
    const ROW_GAP: usize = 22;
    const PAD_X: usize = 20;
    const PAD_Y: usize = 20;

    if view.node_summaries.is_empty() {
        return None;
    }

    let (layers, adj) = compute_dag_layers(&view.node_summaries);
    let max_layer = layers.iter().copied().max().unwrap_or(0);
    let mut columns: Vec<Vec<usize>> = vec![Vec::new(); max_layer + 1];
    for (idx, &col) in layers.iter().enumerate() {
        columns[col].push(idx);
    }

    let child_count = view.snapshot.child_workflows.len();
    let node_dims: Vec<(usize, usize)> = view
        .node_summaries
        .iter()
        .map(|node| {
            if node.kind == "sub_workflow_fork" {
                let rows = child_count.max(1);
                let h = 68 + rows * CHILD_PILL_H + rows.saturating_sub(1) * CHILD_PILL_GAP + 14;
                (FORK_NODE_W, h)
            } else {
                (BASE_NODE_W, BASE_NODE_H)
            }
        })
        .collect();

    let col_widths: Vec<usize> = columns
        .iter()
        .map(|col_nodes| {
            col_nodes
                .iter()
                .map(|&idx| node_dims[idx].0)
                .max()
                .unwrap_or(BASE_NODE_W)
        })
        .collect();
    let col_heights: Vec<usize> = columns
        .iter()
        .map(|col_nodes| {
            let sum_h: usize = col_nodes.iter().map(|&idx| node_dims[idx].1).sum();
            sum_h + col_nodes.len().saturating_sub(1) * ROW_GAP
        })
        .collect();

    let content_h = col_heights.iter().copied().max().unwrap_or(BASE_NODE_H);
    let total_cols_w: usize = col_widths.iter().sum();
    let width = PAD_X * 2 + total_cols_w + max_layer * COL_GAP;
    let height = PAD_Y * 2 + content_h;

    let mut coords = vec![(0usize, 0usize); view.node_summaries.len()];
    let mut cur_x = PAD_X;
    for (col_idx, col_nodes) in columns.iter().enumerate() {
        let col_h = col_heights[col_idx];
        let mut cur_y = PAD_Y + content_h.saturating_sub(col_h) / 2;
        for &node_idx in col_nodes {
            coords[node_idx] = (cur_x, cur_y);
            cur_y += node_dims[node_idx].1 + ROW_GAP;
        }
        cur_x += col_widths[col_idx] + COL_GAP;
    }

    let escalated_steps: BTreeSet<&str> = view
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Escalated || t.escalation_tier > 0)
        .map(|t| t.step_id.as_str())
        .collect();

    let mut roc_edges = Vec::new();
    for (u, targets) in adj.iter().enumerate() {
        let from_node = &view.node_summaries[u];
        let (ux, uy) = coords[u];
        let (uw, uh) = node_dims[u];
        let x1 = ux + uw;
        let y1 = uy + uh / 2;
        let from_col = layers[u];

        for &v in targets {
            let to_node = &view.node_summaries[v];
            let (vx, vy) = coords[v];
            let (_, vh) = node_dims[v];
            let x2 = vx;
            let y2 = vy + vh / 2;
            let to_col = layers[v];

            let (edge_cls, marker_id) = if from_node.status == "completed"
                && matches!(
                    to_node.status,
                    "completed" | "active" | "expired" | "cancelled"
                ) {
                ("is-taken", "portico-wf-arrow-taken")
            } else if from_node.status == "skipped" || to_node.status == "skipped" {
                ("is-skipped", "portico-wf-arrow-skipped")
            } else {
                ("is-pending", "portico-wf-arrow")
            };

            let path_d = if x2 > x1 {
                let dx = ((x2 - x1) / 2).max(28);
                let cx1 = x1 + dx;
                let cx2 = x2.saturating_sub(dx);
                let spans_intermediate = to_col > from_col + 1;
                let crosses_node = spans_intermediate
                    && y1.abs_diff(y2) < BASE_NODE_H / 2
                    && (from_col + 1..to_col).any(|mid_col| {
                        columns[mid_col].iter().any(|&mid_idx| {
                            let mid_y = coords[mid_idx].1;
                            let mid_h = node_dims[mid_idx].1;
                            y1 >= mid_y && y1 <= mid_y + mid_h
                        })
                    });
                if crosses_node {
                    let arc_offset = BASE_NODE_H / 2 + 18;
                    let cy = if y1 > PAD_Y + arc_offset {
                        y1 - arc_offset
                    } else {
                        y1 + arc_offset
                    };
                    format!("M {x1} {y1} C {cx1} {cy}, {cx2} {cy}, {x2} {y2}")
                } else {
                    format!("M {x1} {y1} C {cx1} {y1}, {cx2} {y2}, {x2} {y2}")
                }
            } else {
                let loop_y = uy.saturating_sub(18).max(8);
                format!(
                    "M {x1} {y1} C {} {loop_y}, {} {loop_y}, {x2} {y2}",
                    x1 + 36,
                    x2.saturating_sub(36)
                )
            };

            roc_edges.push(crate::generated::workflow_views::SvgDagEdge {
                from_id: from_node.step_id.as_str().to_owned(),
                to_id: to_node.step_id.as_str().to_owned(),
                edge_class: edge_cls.to_owned(),
                path_d,
                marker_id: marker_id.to_owned(),
            });
        }
    }

    let roc_nodes: Vec<crate::generated::workflow_views::SvgDagNode> = view
        .node_summaries
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let (x, y) = coords[idx];
            let (nw, nh) = node_dims[idx];
            let kind_pill = svg_node_kind_pill(node.kind);
            let is_subwf_fork = node.kind == "sub_workflow_fork";
            let pill_w = if is_subwf_fork {
                nw.saturating_sub(42)
            } else {
                (kind_pill.len() * 7 + 14).max(46)
            };
            let is_escalated =
                node.status == "active" && escalated_steps.contains(node.step_id.as_str());
            let status_label = if is_escalated {
                "escalated"
            } else {
                node.status
            };
            let badge_cx = nw.saturating_sub(20);
            let (badge_kind, badge_path_d) = match node.status {
                "completed" => (
                    "completed",
                    format!(
                        "M {} 18 L {} 21 L {}.5 15",
                        badge_cx.saturating_sub(4),
                        badge_cx.saturating_sub(1),
                        badge_cx + 4
                    ),
                ),
                "active" if is_escalated => ("escalated", String::new()),
                "active" => ("active", String::new()),
                "expired" | "cancelled" => (
                    "danger",
                    format!(
                        "M {} 15 L {} 21 M {} 15 L {} 21",
                        badge_cx.saturating_sub(3),
                        badge_cx + 3,
                        badge_cx + 3,
                        badge_cx.saturating_sub(3)
                    ),
                ),
                _ => ("none", String::new()),
            };

            if is_subwf_fork {
                let short_title = truncate_svg_label(&node.title, 34);
                let (done, total) = bundle_progress_counts(&view.snapshot.child_workflows);
                let child_pills = view
                    .snapshot
                    .child_workflows
                    .iter()
                    .enumerate()
                    .map(|(c_idx, link)| {
                        let py = 68 + c_idx * (CHILD_PILL_H + CHILD_PILL_GAP);
                        let pw = nw.saturating_sub(24);
                        let (_, _, tone) = child_workflow_status_meta(link.status);
                        let svg_st = child_workflow_svg_status_label(link.status);
                        let cid = link.child_instance_id.as_str();
                        let child_href = append_principal_and_tenant_query(
                            &format!("/workflows/{cid}"),
                            principal_slug,
                            &view.snapshot.tenant_id,
                        );
                        let branch_lbl = truncate_svg_label(link.branch_id.as_str(), 18);
                        crate::generated::workflow_views::SvgDagChildPill {
                            child_href,
                            child_instance_id: cid.to_owned(),
                            branch_id: link.branch_id.as_str().to_owned(),
                            branch_label: branch_lbl,
                            svg_status: svg_st.to_owned(),
                            tone_class: tone.to_owned(),
                            aria_label: format!(
                                "Open sub-workflow branch {} ({svg_st})",
                                link.branch_id.as_str()
                            ),
                            title_tooltip: format!(
                                "Open sub-workflow {cid} ({} · {svg_st})",
                                link.branch_id.as_str()
                            ),
                            py: py as u64,
                            pw: pw as u64,
                            status_x: pw.saturating_sub(10) as u64,
                            pill_h: CHILD_PILL_H as u64,
                        }
                    })
                    .collect();
                crate::generated::workflow_views::SvgDagNode {
                    step_id: node.step_id.as_str().to_owned(),
                    status: node.status.to_owned(),
                    status_label: status_label.to_owned(),
                    kind_pill: kind_pill.to_owned(),
                    is_subwf_fork: true,
                    is_escalated,
                    x: x as u64,
                    y: y as u64,
                    width: nw as u64,
                    height: nh as u64,
                    pill_w: pill_w as u64,
                    badge_cx: badge_cx as u64,
                    badge_kind: badge_kind.to_owned(),
                    badge_path_d,
                    short_title,
                    aria_label: format!(
                        "{} ({kind_pill}, {done}/{total} complete, {status_label})",
                        node.title
                    ),
                    title_tooltip: format!(
                        "{} ({}) — {done}/{total} sub-workflows complete",
                        node.title,
                        node.step_id.as_str()
                    ),
                    fork_progress_label: format!("{done}/{total} sub-workflows · {status_label}"),
                    child_pills,
                }
            } else {
                let short_title = truncate_svg_label(&node.title, 24);
                crate::generated::workflow_views::SvgDagNode {
                    step_id: node.step_id.as_str().to_owned(),
                    status: node.status.to_owned(),
                    status_label: status_label.to_owned(),
                    kind_pill: kind_pill.to_owned(),
                    is_subwf_fork: false,
                    is_escalated,
                    x: x as u64,
                    y: y as u64,
                    width: nw as u64,
                    height: nh as u64,
                    pill_w: pill_w as u64,
                    badge_cx: badge_cx as u64,
                    badge_kind: badge_kind.to_owned(),
                    badge_path_d,
                    short_title,
                    aria_label: format!("{} ({kind_pill}, {status_label})", node.title),
                    title_tooltip: format!(
                        "{} ({}) — {status_label}",
                        node.title,
                        node.step_id.as_str()
                    ),
                    fork_progress_label: String::new(),
                    child_pills: Vec::new(),
                }
            }
        })
        .collect();

    Some(crate::generated::workflow_views::SvgDagDiagram {
        width: width as u64,
        height: height as u64,
        aria_label: format!("Workflow DAG diagram for {}", view.def_title),
        edges: roc_edges,
        nodes: roc_nodes,
    })
}

fn empty_svg_dag_diagram() -> crate::generated::workflow_views::SvgDagDiagram {
    crate::generated::workflow_views::SvgDagDiagram {
        width: 0,
        height: 0,
        aria_label: String::new(),
        edges: Vec::new(),
        nodes: Vec::new(),
    }
}

/// Renders the `/workflows/{instance_id}` inspection page body showing the visual DAG stepper,
/// interactive task list, scheduled SLA timers, current JSON state, and append-only event timeline.
pub fn render_workflow_detail_body(
    view: &WorkflowInstanceView,
    resolved: &ResolvedPrincipal,
    now_unix: u64,
    can_tick_timers: bool,
) -> String {
    render_workflow_detail_body_with_parent(view, None, resolved, now_unix, can_tick_timers)
}

/// Same as [`render_workflow_detail_body`], optionally hydrating the prominent Child Context Banner
/// (`data-wf-parent-banner="true"`) with sibling sub-workflow pills from `parent_view`.
pub fn render_workflow_detail_body_with_parent(
    view: &WorkflowInstanceView,
    parent_view: Option<&WorkflowInstanceView>,
    resolved: &ResolvedPrincipal,
    now_unix: u64,
    can_tick_timers: bool,
) -> String {
    let snap = &view.snapshot;
    let principal_slug = resolved.principal_slug.as_str();
    let tenant_id = resolved.tenant_id.as_str();
    let home_href = append_principal_and_tenant_query("/home", principal_slug, tenant_id);
    let status_str = snap.status.as_str();
    let status_pill = match snap.status {
        portico_core::WorkflowStatus::Completed => "pill-success",
        portico_core::WorkflowStatus::Rejected | portico_core::WorkflowStatus::Expired => "pill-danger",
        portico_core::WorkflowStatus::Waiting | portico_core::WorkflowStatus::Running => "pill-primary",
        portico_core::WorkflowStatus::Pending | portico_core::WorkflowStatus::Cancelled => "pill-warning",
    };

    let parent_opt = build_child_parent_banner_model(view, parent_view, principal_slug);
    let has_parent_banner = parent_opt.is_some();
    let parent_banner = parent_opt.unwrap_or_else(empty_child_parent_banner);

    let bundle_opt = build_change_bundle_card_model(view, principal_slug, false);
    let has_bundle_card = bundle_opt.is_some();
    let bundle_card = bundle_opt.unwrap_or_else(empty_change_bundle_card);

    let dag_opt = build_workflow_svg_dag_model(view, principal_slug);
    let has_svg_dag = dag_opt.is_some();
    let svg_dag = dag_opt.unwrap_or_else(empty_svg_dag_diagram);

    let steps: Vec<crate::generated::workflow_views::WorkflowStepSummary> = view
        .node_summaries
        .iter()
        .map(|node| {
            let step_class = match node.status {
                "completed" => " is-done",
                "active" => " is-active",
                "expired" => " is-escalated",
                _ => "",
            };
            crate::generated::workflow_views::WorkflowStepSummary {
                step_id: node.step_id.as_str().to_owned(),
                title: node.title.clone(),
                status: node.status.to_owned(),
                step_class: step_class.to_owned(),
            }
        })
        .collect();

    let tasks: Vec<crate::generated::workflow_views::InboxTaskRow> = view
        .tasks
        .iter()
        .map(|task| {
            let tv = WorkflowTaskView {
                task: task.clone(),
                def_id: snap.def_id.clone(),
                def_title: view.def_title.clone(),
                instance_status: snap.status,
                instance_version: snap.version,
                domain_scope: task.domain_scope.clone(),
                hydrated_values_json: "{}".to_owned(),
                form_schema: None,
                allowed_outcomes: Vec::new(),
            };
            build_roc_inbox_task_row(&tv, principal_slug, tenant_id, resolved.read_only, now_unix)
        })
        .collect();

    let roc_timers: Vec<crate::generated::workflow_views::WorkflowTimerRow> = view
        .timers
        .iter()
        .map(|timer| {
            let (state_label, state_pill) = if timer.fired_at_unix.is_some() {
                ("fired", "pill-success")
            } else if timer.cancelled_at_unix.is_some() {
                ("cancelled", "")
            } else {
                ("pending", "pill-warning")
            };
            let is_pending = timer.is_pending();
            let (sla_urgency_class, sla_label) = if is_pending {
                let (u, l) = format_sla_countdown(timer.fire_at_unix, now_unix);
                (u.to_owned(), l)
            } else {
                (String::new(), String::new())
            };
            crate::generated::workflow_views::WorkflowTimerRow {
                timer_id: timer.timer_id.as_str().to_owned(),
                kind: timer.kind.as_str().to_owned(),
                tier: u64::from(timer.tier),
                state_label: state_label.to_owned(),
                state_pill: state_pill.to_owned(),
                is_pending,
                fire_at_unix: timer.fire_at_unix,
                sla_urgency_class,
                sla_label,
            }
        })
        .collect();

    let roc_events: Vec<crate::generated::workflow_views::WorkflowEventRow> = view
        .events
        .iter()
        .map(|ev| {
            let tone_class = if ev.event_kind.contains("escalat")
                || ev.event_kind.contains("expir")
                || ev.event_kind.contains("reject")
                || ev.event_kind.contains("cancel")
            {
                " is-escalated"
            } else if ev.event_kind.contains("completed") || ev.event_kind.contains("finished") {
                " is-done"
            } else {
                " is-active"
            };
            crate::generated::workflow_views::WorkflowEventRow {
                seq: ev.seq,
                event_kind: ev.event_kind.clone(),
                actor_id: ev.actor_id.clone(),
                step_id: if ev.step_id.is_empty() {
                    "-".to_owned()
                } else {
                    ev.step_id.clone()
                },
                recorded_at_unix: ev.recorded_at_unix,
                payload_json: ev.payload_json.clone(),
                tone_class: tone_class.to_owned(),
            }
        })
        .collect();

    let show_tick_btn = can_tick_timers && snap.status.terminal_outcome().is_none();
    let show_cancel_btn = snap.status.terminal_outcome().is_none()
        && (resolved.is_governor()
            || resolved.principal.actor_id() == snap.initiator_id.as_str()
            || resolved.principal_slug == snap.initiator_id.as_str());
    let pretty_state_json = serde_json::from_str::<serde_json::Value>(&snap.state_json)
        .ok()
        .and_then(|val| serde_json::to_string_pretty(&val).ok())
        .unwrap_or_else(|| snap.state_json.clone());
    let workflows_href = append_principal_and_tenant_query("/workflows", principal_slug, tenant_id);
    let completed_steps = view
        .node_summaries
        .iter()
        .filter(|n| n.status == "completed")
        .count();

    crate::generated::workflow_views::render_workflow_detail_page_html(
        crate::generated::workflow_views::WorkflowDetailPageModel {
            instance_id: snap.instance_id.as_str().to_owned(),
            def_id: snap.def_id.as_str().to_owned(),
            def_version: u64::from(snap.def_version.get()),
            def_title: view.def_title.clone(),
            scope_label: snap.domain_scope.label(),
            status_str: status_str.to_owned(),
            status_pill: status_pill.to_owned(),
            version: snap.version,
            initiator_id: snap.initiator_id.as_str().to_owned(),
            workflows_href,
            home_href,
            show_tick_btn,
            show_cancel_btn,
            read_only: resolved.read_only,
            has_parent_banner,
            parent_banner,
            has_bundle_card,
            bundle_card,
            tasks,
            has_svg_dag,
            svg_dag,
            steps,
            completed_steps: u64::try_from(completed_steps).unwrap_or(0),
            timers: roc_timers,
            pretty_state_json,
            events: roc_events,
        },
    )
}

/// Render context for the dedicated `/workflows` Durable Workflows Console.
pub struct WorkflowsConsoleRenderContext<'a> {
    pub resolved: &'a ResolvedPrincipal,
    pub definitions: &'a [ValidatedWorkflowDef],
    pub instances: &'a [WorkflowInstanceView],
    pub caller_open_tasks: &'a [WorkflowTaskView],
    pub all_open_tasks: &'a [WorkflowTaskView],
    pub store_backend: &'a str,
    pub now_unix: u64,
    pub can_tick_timers: bool,
    pub focused_instance_id: Option<&'a str>,
}

fn format_compact_duration(secs: u64) -> String {
    if secs >= crate::constants::SECS_PER_DAY {
        format!("{}d", secs / crate::constants::SECS_PER_DAY)
    } else if secs >= crate::constants::SECS_PER_HOUR {
        format!("{}h", secs / crate::constants::SECS_PER_HOUR)
    } else if secs >= crate::constants::SECS_PER_MINUTE {
        format!("{}m", secs / crate::constants::SECS_PER_MINUTE)
    } else {
        format!("{secs}s")
    }
}

fn build_roc_workflow_def_steps(
    def: &ValidatedWorkflowDef,
) -> Vec<crate::generated::workflow_views::DagStepPreview> {
    use crate::generated::workflow_views::{DagStepBadge, DagStepPreview};

    let nodes: Vec<&WorkflowNode> = def.nodes().collect();
    let last_idx = nodes.len().saturating_sub(1);
    nodes
        .into_iter()
        .enumerate()
        .map(|(idx, node)| {
            let (kind_label, kind_tone, step_title, badges) = match node {
                WorkflowNode::Approval {
                    title, sod, sla, ..
                } => {
                    let mut badges = Vec::new();
                    match sod {
                        SodPolicy::None => {}
                        SodPolicy::NotInitiator => badges.push(DagStepBadge {
                            css_class: "pill pill-warning".to_owned(),
                            label: "SoD".to_owned(),
                            title: "Separation of Duties: initiator cannot approve".to_owned(),
                        }),
                        SodPolicy::NotActorOf(step) => badges.push(DagStepBadge {
                            css_class: "pill pill-warning".to_owned(),
                            label: "SoD".to_owned(),
                            title: format!("SoD: distinct from {}", step.as_str()),
                        }),
                    }
                    if let Some(sla_policy) = sla {
                        let sla_txt = sla_policy
                            .expire_after_secs
                            .map(|nz| format!("SLA {}", format_compact_duration(nz.get())))
                            .or_else(|| {
                                sla_policy.escalations.first().map(|e| {
                                    format!("Esc {}", format_compact_duration(e.after_secs.get()))
                                })
                            })
                            .unwrap_or_else(|| "SLA".to_owned());
                        badges.push(DagStepBadge {
                            css_class: "pill pill-info mono".to_owned(),
                            label: sla_txt,
                            title: String::new(),
                        });
                    }
                    ("Approval", "is-approval", title.as_str(), badges)
                }
                WorkflowNode::Acknowledgement { title, sla, .. } => {
                    let badges = sla.as_ref().map_or_else(Vec::new, |sla_policy| {
                        let sla_txt = sla_policy.expire_after_secs.map_or_else(
                            || "SLA".to_owned(),
                            |nz| format!("SLA {}", format_compact_duration(nz.get())),
                        );
                        vec![DagStepBadge {
                            css_class: "pill pill-info mono".to_owned(),
                            label: sla_txt,
                            title: String::new(),
                        }]
                    });
                    ("Ack", "is-ack", title.as_str(), badges)
                }
                WorkflowNode::HumanTask { title, sla, .. } => {
                    let badges = sla.as_ref().map_or_else(Vec::new, |sla_policy| {
                        let sla_txt = sla_policy.expire_after_secs.map_or_else(
                            || "SLA".to_owned(),
                            |nz| format!("SLA {}", format_compact_duration(nz.get())),
                        );
                        vec![DagStepBadge {
                            css_class: "pill pill-info mono".to_owned(),
                            label: sla_txt,
                            title: String::new(),
                        }]
                    });
                    ("Task", "is-task", title.as_str(), badges)
                }
                WorkflowNode::ExclusiveBranch { id, branches, .. } => (
                    "Branch",
                    "is-branch",
                    id.as_str(),
                    vec![DagStepBadge {
                        css_class: "pill mono".to_owned(),
                        label: format!("{} rules", branches.len()),
                        title: String::new(),
                    }],
                ),
                WorkflowNode::ParallelFork { id, branches, .. } => (
                    "Fork",
                    "is-fork",
                    id.as_str(),
                    vec![DagStepBadge {
                        css_class: "pill mono".to_owned(),
                        label: format!("{}x", branches.len()),
                        title: String::new(),
                    }],
                ),
                WorkflowNode::SubWorkflowFork {
                    id,
                    title,
                    branches,
                    join_policy,
                    ..
                } => {
                    let join_lbl = match join_policy {
                        JoinPolicy::WaitAll => "WAIT ALL".to_owned(),
                        JoinPolicy::FirstCompleted => "FIRST".to_owned(),
                        JoinPolicy::Quorum(q) => format!("QUORUM {}", q.get()),
                    };
                    let label = if title.trim().is_empty() {
                        id.as_str()
                    } else {
                        title.as_str()
                    };
                    (
                        "Sub-Workflow Fork",
                        "is-subwf-fork",
                        label,
                        vec![DagStepBadge {
                            css_class: "pill pill-accent mono".to_owned(),
                            label: format!("{} sub-wf · {join_lbl}", branches.len()),
                            title: String::new(),
                        }],
                    )
                }
                WorkflowNode::ServiceTask { title, action, .. } => {
                    let act_lbl = match action {
                        ServiceActionSpec::PromoteCanary { .. } => "PromoteCanary",
                        ServiceActionSpec::EmitOutboxEvent { .. } => "OutboxEvent",
                        ServiceActionSpec::PromoteCedarPolicy => "PromoteCedar",
                        ServiceActionSpec::GrantDatasetAccess => "GrantAccess",
                        ServiceActionSpec::InvokeSliceWebhook { .. } => "SliceWebhook",
                        ServiceActionSpec::PromoteScript { .. } => "PromoteScript",
                    };
                    (
                        "Service",
                        "is-service",
                        title.as_str(),
                        vec![DagStepBadge {
                            css_class: "pill pill-accent mono".to_owned(),
                            label: act_lbl.to_owned(),
                            title: String::new(),
                        }],
                    )
                }
                WorkflowNode::Delay {
                    id, duration_secs, ..
                } => (
                    "Delay",
                    "is-delay",
                    id.as_str(),
                    vec![DagStepBadge {
                        css_class: "pill mono".to_owned(),
                        label: format_compact_duration(duration_secs.get()),
                        title: String::new(),
                    }],
                ),
                WorkflowNode::Terminal { id, outcome } => {
                    let tone_cls = match outcome {
                        portico_core::TerminalOutcome::Completed => "pill-success",
                        portico_core::TerminalOutcome::Rejected
                        | portico_core::TerminalOutcome::Expired => "pill-danger",
                        portico_core::TerminalOutcome::Cancelled => "pill-warning",
                    };
                    (
                        "Terminal",
                        "is-terminal",
                        id.as_str(),
                        vec![DagStepBadge {
                            css_class: format!("pill {tone_cls}"),
                            label: outcome.as_str().to_owned(),
                            title: String::new(),
                        }],
                    )
                }
            };
            DagStepPreview {
                step_id: node.id().as_str().to_owned(),
                kind_label: kind_label.to_owned(),
                kind_tone: kind_tone.to_owned(),
                step_title: step_title.to_owned(),
                badges,
                has_arrow: idx < last_idx,
            }
        })
        .collect()
}

/// Extracts up to two concise domain-neutral subject tokens from `state_json`
/// (e.g. target dataset/product/slice/domain + version/tier/venue) for table display & search.
fn extract_workflow_state_summary(state_json: &str) -> String {
    const PRIORITY_KEYS: &[&str] = &[
        "dataset",
        "product_id",
        "domain_name",
        "agent_id",
        "slice_id",
        "column_name",
        "classification",
        "release_version",
        "retiring_version",
        "venue",
        "period",
        "delegation_id",
    ];
    let Ok(serde_json::Value::Object(root)) = serde_json::from_str::<serde_json::Value>(state_json)
    else {
        return String::new();
    };

    let mut flat: Vec<(&str, &str)> = Vec::new();
    for (k, v) in &root {
        match v {
            serde_json::Value::String(s) => {
                let trimmed = s.trim();
                if (2..=48).contains(&trimmed.len()) {
                    flat.push((k.as_str(), trimmed));
                }
            }
            serde_json::Value::Object(inner) => {
                for (ik, iv) in inner {
                    if let serde_json::Value::String(s) = iv {
                        let trimmed = s.trim();
                        if (2..=48).contains(&trimmed.len()) {
                            flat.push((ik.as_str(), trimmed));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut chosen: Vec<&str> = Vec::new();
    for &key in PRIORITY_KEYS {
        if let Some((_, val)) = flat.iter().find(|(k, _)| *k == key)
            && !chosen.contains(val)
        {
            chosen.push(*val);
            if chosen.len() == 2 {
                break;
            }
        }
    }
    if chosen.is_empty() {
        for (_, val) in flat.into_iter().take(2) {
            if !chosen.contains(&val) {
                chosen.push(val);
            }
        }
    }
    chosen.join(" · ")
}

/// Renders the dedicated `/workflows` Durable Workflows Console body.
pub fn render_workflow_instances_fragment(
    ctx: &WorkflowsConsoleRenderContext<'_>,
    active_filter: &str,
    query: &str,
) -> String {
    let (rows, st) = build_workflow_instances_model(ctx, active_filter, query);
    crate::generated::workflow_views::render_instances_region_html(rows, st)
}

fn build_workflow_instances_model(
    ctx: &WorkflowsConsoleRenderContext<'_>,
    active_filter: &str,
    query: &str,
) -> (
    Vec<crate::generated::workflow_views::WorkflowInstanceRow>,
    crate::generated::workflow_views::WorkflowInstancesState,
) {
    use crate::generated::workflow_views::{WorkflowInstanceRow, WorkflowInstancesState};

    let principal_slug = ctx.resolved.principal_slug.as_str();
    let active_instances = ctx
        .instances
        .iter()
        .filter(|v| v.snapshot.status.terminal_outcome().is_none())
        .count();
    let completed_instances = ctx
        .instances
        .iter()
        .filter(|v| v.snapshot.status == WorkflowStatus::Completed)
        .count();
    let escalated_tasks_total = ctx
        .all_open_tasks
        .iter()
        .filter(|tv| tv.task.status == TaskStatus::Escalated || tv.task.escalation_tier > 0)
        .count();

    let caller_task_by_instance: BTreeMap<&str, &str> = ctx
        .caller_open_tasks
        .iter()
        .filter(|tv| tv.task.status.is_active())
        .fold(BTreeMap::new(), |mut acc, tv| {
            acc.entry(tv.task.instance_id.as_str())
                .or_insert_with(|| tv.task.task_id.as_str());
            acc
        });

    let instances_by_id: BTreeMap<&str, &WorkflowInstanceView> = ctx
        .instances
        .iter()
        .map(|v| (v.snapshot.instance_id.as_str(), v))
        .collect();

    let rows: Vec<WorkflowInstanceRow> = ctx
        .instances
        .iter()
        .map(|view| {
            let snap = &view.snapshot;
            let iid = snap.instance_id.as_str();
            let status_str = snap.status.as_str();
            let is_active = snap.status.terminal_outcome().is_none();
            let open_cnt = view.tasks.iter().filter(|t| t.status.is_active()).count();
            let has_escalated = view
                .tasks
                .iter()
                .any(|t| t.status == TaskStatus::Escalated || t.escalation_tier > 0);
            let is_expired = snap.status == WorkflowStatus::Expired
                || view
                    .timers
                    .iter()
                    .any(|tm| tm.kind == portico_core::TimerKind::Expiration && tm.fired_at_unix.is_some());
            let status_pill = match snap.status {
                WorkflowStatus::Completed => "pill-success",
                WorkflowStatus::Rejected | WorkflowStatus::Expired => "pill-danger",
                WorkflowStatus::Waiting | WorkflowStatus::Running => "pill-primary",
                WorkflowStatus::Pending | WorkflowStatus::Cancelled => "pill-warning",
            };
            let inspect_href = append_principal_and_tenant_query(
                &format!("/workflows/{iid}"),
                principal_slug,
                &ctx.resolved.tenant_id,
            );
            let is_mine = caller_task_by_instance.contains_key(iid);
            let review_task_id = caller_task_by_instance
                .get(iid)
                .map(|tid| (*tid).to_owned())
                .unwrap_or_default();
            let active_assignees: Vec<&str> = view
                .tasks
                .iter()
                .filter(|t| t.status.is_active())
                .filter_map(|t| t.assignee_role.as_ref().map(portico_core::RoleName::as_str))
                .collect();
            let active_assignees_csv = active_assignees.join(", ");
            let bundle_badge_text = if snap.child_workflows.is_empty() {
                String::new()
            } else {
                let (done, total) = bundle_progress_counts(&snap.child_workflows);
                format!("CHANGE BUNDLE · {done}/{total}")
            };
            let (parent_instance_id, parent_href, parent_progress_text) =
                if let Some(ref pid) = snap.parent_instance_id {
                    let (done, total) = instances_by_id.get(pid.as_str()).map_or_else(
                        || (usize::from(snap.status == WorkflowStatus::Completed), 1),
                        |pv| bundle_progress_counts(&pv.snapshot.child_workflows),
                    );
                    let phref = append_principal_and_tenant_query(
                        &format!("/workflows/{}", pid.as_str()),
                        principal_slug,
                        &ctx.resolved.tenant_id,
                    );
                    let branch_txt = snap
                        .parent_branch_id
                        .as_ref()
                        .map_or_else(String::new, |b| format!(" · {}", b.as_str()));
                    (
                        pid.as_str().to_owned(),
                        phref,
                        format!("{done}/{total} branches complete{branch_txt}"),
                    )
                } else {
                    (String::new(), String::new(), String::new())
                };
            let context_summary = extract_workflow_state_summary(&snap.state_json);
            let search_hay = format!(
                "{} {} {} {} {} {} {} {}",
                iid,
                view.def_title,
                snap.def_id.as_str(),
                snap.initiator_id.as_str(),
                status_str,
                active_assignees.join(" "),
                context_summary,
                snap.parent_instance_id
                    .as_ref()
                    .map_or("", portico_core::WorkflowInstanceId::as_str),
            )
            .to_ascii_lowercase();

            WorkflowInstanceRow {
                instance_id: iid.to_owned(),
                inspect_href,
                def_id: snap.def_id.as_str().to_owned(),
                def_title: view.def_title.clone(),
                status: status_str.to_owned(),
                status_lower: status_str.to_ascii_lowercase(),
                status_pill: status_pill.to_owned(),
                version: snap.version,
                initiator_id: snap.initiator_id.as_str().to_owned(),
                scope_label: snap.domain_scope.label(),
                open_task_count: u64::try_from(open_cnt).unwrap_or(0),
                active_assignees: active_assignees_csv,
                review_task_id,
                is_active,
                is_mine,
                has_escalated,
                is_expired,
                is_bundle: !snap.child_workflows.is_empty(),
                bundle_badge_text,
                parent_instance_id,
                parent_href,
                parent_progress_text,
                context_summary,
                search_hay,
            }
        })
        .collect();

    let trimmed = query.trim().to_owned();
    let norm_filter = if active_filter.trim().is_empty() {
        "all".to_owned()
    } else {
        active_filter.trim().to_ascii_lowercase()
    };
    let fragment_base = format!(
        "/api/workflows/fragments/instances?principal={}&tenant={}",
        percent_encode_query(principal_slug),
        percent_encode_query(&ctx.resolved.tenant_id),
    );
    let st = WorkflowInstancesState {
        tenant_id: ctx.resolved.tenant_id.clone(),
        active_filter: norm_filter,
        query_lower: trimmed.to_ascii_lowercase(),
        query: trimmed,
        caller_open_count: u64::try_from(ctx.caller_open_tasks.len()).unwrap_or(0),
        active_count: u64::try_from(active_instances).unwrap_or(0),
        escalated_count: u64::try_from(escalated_tasks_total).unwrap_or(0),
        completed_count: u64::try_from(completed_instances).unwrap_or(0),
        fragment_base,
    };

    (rows, st)
}

/// Pure metadata projection for a single `portico_core::FieldKind`:
/// returns `(display_adt_name, is_typed_domain_adt, conditional_branch_label)`.
fn describe_field_kind(kind: &portico_core::FieldKind) -> (&'static str, bool, Option<String>) {
    match kind {
        portico_core::FieldKind::Conditional {
            inner,
            when_field,
            when_equals,
            branch_label,
        } => {
            let (name, is_adt, _) = describe_field_kind(inner);
            let branch = if branch_label.trim().is_empty() {
                format!("{when_field} = {when_equals}")
            } else {
                branch_label.clone()
            };
            (name, is_adt, Some(branch))
        }
        portico_core::FieldKind::TaxonomyScope { .. } => ("TaxonomyScope", true, None),
        portico_core::FieldKind::CertificationPeriod { .. } => ("CertificationPeriod", true, None),
        portico_core::FieldKind::SlaScope { .. } => ("CertificationScope", true, None),
        portico_core::FieldKind::EntityRef { .. } => ("AssetRef", true, None),
        portico_core::FieldKind::SchemaTarget { .. } => ("SchemaTarget", true, None),
        portico_core::FieldKind::Classification { .. } => ("DataClassification", true, None),
        portico_core::FieldKind::BoundedMeasure { .. } => ("BoundedMeasure", true, None),
        portico_core::FieldKind::SlaTarget { .. } => ("SlaTargetValue", true, None),
        portico_core::FieldKind::SemVer { .. } => ("SemVerValue", true, None),
        portico_core::FieldKind::PartitionKey { .. } => ("PartitionKey", true, None),
        portico_core::FieldKind::SliceRef => ("SliceRef", true, None),
        portico_core::FieldKind::DelegationRef { .. } => ("DelegationRef", true, None),
        portico_core::FieldKind::ActionScopes => ("ActionScopes", true, None),
        portico_core::FieldKind::Text { multiline, .. } => {
            if *multiline {
                ("Textarea", false, None)
            } else {
                ("Text", false, None)
            }
        }
        portico_core::FieldKind::Integer { .. } => ("Integer", false, None),
        portico_core::FieldKind::Decimal { .. } => ("Decimal", false, None),
        portico_core::FieldKind::Boolean { .. } => ("Boolean", false, None),
        portico_core::FieldKind::SingleSelect { .. } => ("SingleSelect", false, None),
        portico_core::FieldKind::MultiSelect { .. } => ("MultiSelect", false, None),
        portico_core::FieldKind::DateTime { .. } => ("DateTime", false, None),
        portico_core::FieldKind::Attestation { .. } => ("Attestation", false, None),
        portico_core::FieldKind::ReadOnlyContext { .. } => ("ReadOnlyContext", false, None),
    }
}

fn build_roc_workflow_form_fields(
    def: &ValidatedWorkflowDef,
) -> (Vec<crate::generated::workflow_views::FormFieldBadge>, u64) {
    let Some(schema) = def
        .start_form_schema_id()
        .and_then(|sid| def.form_schema(sid))
    else {
        return (Vec::new(), 0);
    };
    let badges: Vec<crate::generated::workflow_views::FormFieldBadge> = schema
        .fields
        .iter()
        .map(|f| {
            let (adt_type, is_typed_adt, cond_label) = describe_field_kind(&f.kind);
            crate::generated::workflow_views::FormFieldBadge {
                key: f.key.as_str().to_owned(),
                label: f.label.clone(),
                adt_type: adt_type.to_owned(),
                is_typed_adt,
                is_conditional: cond_label.is_some(),
                branch_label: cond_label.unwrap_or_default(),
                required: f.required,
            }
        })
        .collect();
    let typed_count = u64::try_from(badges.iter().filter(|b| b.is_typed_adt).count()).unwrap_or(0);
    (badges, typed_count)
}

fn build_adt_library_catalog(
    definitions: &[ValidatedWorkflowDef],
) -> Vec<crate::generated::workflow_views::AdtLibraryEntry> {
    const SPECS: &[(&str, &str, &str, &str)] = &[
        (
            "TaxonomyScope",
            "[Domain(DomainId), SubDomain(DomainId, SubDomainId)]",
            "GET /api/forms/options/taxonomy",
            "Hierarchical Domain & Sub-Domain selector bound to the live enterprise taxonomy",
        ),
        (
            "CertificationPeriod",
            "[CertificationPeriod(CalendarYear(1000..9999), [Q1, Q2, Q3, Q4])]",
            "Pure-Roc client/server codec",
            "Validated calendar year + quarter radiogroup for quarterly governance attestations",
        ),
        (
            "CertificationScope",
            "{ items : List(ScopedSlaTarget), notes : Str }",
            "GET /api/forms/options/sla-scope",
            "Cascading dataset/product checklist & SLA dimension chips scoped by TaxonomyScope",
        ),
        (
            "AssetRef",
            "[DatasetRef(Str), DataProductRef(Str), SemanticViewRef(Str), UnstructuredRef(Str)]",
            "GET /api/forms/options/entities",
            "Searchable catalog entity picker with classification, domain, and DQ badges",
        ),
        (
            "SchemaTarget",
            "[PhysicalColumn(Str, Str), SemanticMeasure(Str, Str), MetricViewField(Str, Str)]",
            "GET /api/forms/options/schema-targets",
            "Cascading column / semantic measure picker bound to a parent AssetRef field",
        ),
        (
            "DataClassification",
            "[Public, Internal, Confidential, Restricted]",
            "Cedar CLS/RLS SoD metadata",
            "Classification tier selector with live Cedar masking & Dual-Approval SoD impact banner",
        ),
        (
            "BoundedMeasure",
            "[Percentage(F64), LatencyMs(U64), FreshnessMins(U64), ScorePct(F64)]",
            "Pure-Roc range & threshold engine",
            "Bounded numeric measure with domain preset pills and live threshold tone indicator",
        ),
        (
            "SlaTargetValue",
            "[Freshness(U64, TimeUnit), CompletenessPct(F64), AvailabilityPct(F64), LatencyP99Ms(U64)]",
            "GET /api/forms/options/slas",
            "Contract SLA target input with automatic Pure-Roc weakening detector (is_sla_weakened)",
        ),
        (
            "SemVerValue",
            "{ major : U16, minor : U16, patch : U16, pre : Str }",
            "Pure-Roc SemVer codec",
            "Validated SemVer input with +Patch / +Minor / +Major / +rc1 increment buttons",
        ),
        (
            "PartitionKey",
            "[IsoDate(U16, U8, U8), IsoMonth(U16, U8), QuarterKey(CalendarYear, Quarter)]",
            "Pure-Roc calendar codec",
            "Validated date/month/quarter partition selector with quick Today/Yesterday/Prev Month presets",
        ),
        (
            "SliceRef",
            "[SliceRef(Str)]",
            "GET /api/forms/options/slices",
            "Portal vertical slice selector hydrated from the live SliceRegistry",
        ),
        (
            "DelegationRef",
            "{ agent_id : Str, delegation_id : Str }",
            "GET /api/forms/options/delegations",
            "Active AI agent OBO delegation picker with automatic linked-field hydration",
        ),
        (
            "ActionScopes",
            "List(CedarActionName)",
            "GET /api/forms/options/delegations",
            "Cedar action permission multi-select chips for least-privilege AI agent scopes",
        ),
    ];

    SPECS
        .iter()
        .map(|(adt_name, sig, api, desc)| {
            let mut field_count: usize = 0;
            let mut wf_count: usize = 0;
            for def in definitions {
                let def_matches: usize = def
                    .form_schemas()
                    .values()
                    .flat_map(|s| s.fields.iter())
                    .filter(|f| describe_field_kind(&f.kind).0 == *adt_name)
                    .count();
                if def_matches > 0 {
                    field_count += def_matches;
                    wf_count += 1;
                }
            }
            crate::generated::workflow_views::AdtLibraryEntry {
                adt_name: (*adt_name).to_owned(),
                roc_signature: (*sig).to_owned(),
                option_api: (*api).to_owned(),
                bound_field_count: u64::try_from(field_count).unwrap_or(0),
                workflow_count: u64::try_from(wf_count).unwrap_or(0),
                description: (*desc).to_owned(),
            }
        })
        .collect()
}

pub fn render_workflows_console_body(ctx: &WorkflowsConsoleRenderContext<'_>) -> String {
    let principal_slug = ctx.resolved.principal_slug.as_str();
    let total_defs = ctx.definitions.len();
    let active_instances = ctx
        .instances
        .iter()
        .filter(|v| v.snapshot.status.terminal_outcome().is_none())
        .count();
    let completed_instances = ctx
        .instances
        .iter()
        .filter(|v| v.snapshot.status == WorkflowStatus::Completed)
        .count();
    let open_tasks_total = ctx.all_open_tasks.len();
    let escalated_tasks_total = ctx
        .all_open_tasks
        .iter()
        .filter(|tv| tv.task.status == TaskStatus::Escalated || tv.task.escalation_tier > 0)
        .count();
    let backend_pill_cls = if ctx.store_backend.eq_ignore_ascii_case("postgresql") {
        "pill-success"
    } else {
        "pill-info"
    };

    let roc_defs: Vec<crate::generated::workflow_views::WorkflowDefCard> = ctx
        .definitions
        .iter()
        .map(|def| {
            let (start_form_fields, typed_adt_count) = build_roc_workflow_form_fields(def);
            crate::generated::workflow_views::WorkflowDefCard {
                def_id: def.id().as_str().to_owned(),
                title: def.title().to_owned(),
                version: u64::from(def.version().get()),
                owner_slice: def.owner_slice().as_str().to_owned(),
                description: def.description().to_owned(),
                start_disabled: ctx.resolved.read_only,
                steps: build_roc_workflow_def_steps(def),
                start_form_fields,
                typed_adt_count,
            }
        })
        .collect();
    let adt_catalog = build_adt_library_catalog(ctx.definitions);

    let instances_by_id: BTreeMap<&str, &WorkflowInstanceView> = ctx
        .instances
        .iter()
        .map(|v| (v.snapshot.instance_id.as_str(), v))
        .collect();

    let focused_parent_opt = ctx
        .focused_instance_id
        .and_then(|fid| instances_by_id.get(fid).copied())
        .filter(|v| v.snapshot.parent_instance_id.is_some())
        .and_then(|child_v| {
            let parent_v = child_v
                .snapshot
                .parent_instance_id
                .as_ref()
                .and_then(|pid| instances_by_id.get(pid.as_str()).copied());
            build_child_parent_banner_model(child_v, parent_v, principal_slug)
        });
    let has_focused_parent_banner = focused_parent_opt.is_some();
    let focused_parent_banner = focused_parent_opt.unwrap_or_else(empty_child_parent_banner);

    let bundle_cards: Vec<crate::generated::workflow_views::ChangeBundleCard> = ctx
        .instances
        .iter()
        .filter(|v| !v.snapshot.child_workflows.is_empty())
        .filter_map(|view| {
            let is_focused = ctx
                .focused_instance_id
                .is_some_and(|fid| fid == view.snapshot.instance_id.as_str());
            build_change_bundle_card_model(view, principal_slug, is_focused)
        })
        .collect();

    let (instance_rows, instances_state) = build_workflow_instances_model(ctx, "all", "");

    let mut pending_timers: Vec<(&WorkflowInstanceView, &portico_core::ScheduledTimer)> = ctx
        .instances
        .iter()
        .flat_map(|view| {
            view.timers
                .iter()
                .filter(|tm| tm.is_pending())
                .map(move |tm| (view, tm))
        })
        .collect();
    pending_timers.sort_by_key(|(_, tm)| tm.fire_at_unix);

    let console_timers: Vec<crate::generated::workflow_views::ConsoleTimerRow> = pending_timers
        .into_iter()
        .map(|(view, timer)| {
            let iid = view.snapshot.instance_id.as_str();
            let inspect_href = append_principal_and_tenant_query(
                &format!("/workflows/{iid}"),
                principal_slug,
                &ctx.resolved.tenant_id,
            );
            let (urg_cls, label) = format_sla_countdown(timer.fire_at_unix, ctx.now_unix);
            let task_label = timer
                .task_id
                .as_ref()
                .map_or("-", portico_core::TaskId::as_str);
            crate::generated::workflow_views::ConsoleTimerRow {
                instance_id: iid.to_owned(),
                inspect_href,
                def_title: view.def_title.clone(),
                task_label: task_label.to_owned(),
                kind: timer.kind.as_str().to_owned(),
                tier: u64::from(timer.tier),
                fire_at_unix: timer.fire_at_unix,
                sla_urgency_class: urg_cls.to_owned(),
                sla_label: label,
            }
        })
        .collect();

    let tasks_tone = if escalated_tasks_total > 0 {
        "critical"
    } else if open_tasks_total > 0 {
        "watch"
    } else {
        "healthy"
    };
    let esc_pill_cls = if escalated_tasks_total > 0 {
        "pill-danger"
    } else {
        "pill-info"
    };

    crate::generated::workflow_views::render_workflows_console_page_html(
        crate::generated::workflow_views::WorkflowsConsolePageModel {
            store_backend: ctx.store_backend.to_owned(),
            backend_pill_cls: backend_pill_cls.to_owned(),
            scope_label: ctx.resolved.scope.label(),
            total_defs: u64::try_from(total_defs).unwrap_or(0),
            active_instances: u64::try_from(active_instances).unwrap_or(0),
            total_instances: u64::try_from(ctx.instances.len()).unwrap_or(0),
            open_tasks_total: u64::try_from(open_tasks_total).unwrap_or(0),
            escalated_tasks_total: u64::try_from(escalated_tasks_total).unwrap_or(0),
            caller_open_cnt: u64::try_from(ctx.caller_open_tasks.len()).unwrap_or(0),
            completed_instances: u64::try_from(completed_instances).unwrap_or(0),
            tasks_tone: tasks_tone.to_owned(),
            esc_pill_cls: esc_pill_cls.to_owned(),
            can_tick_timers: ctx.can_tick_timers,
            read_only: ctx.resolved.read_only,
            has_focused_parent_banner,
            focused_parent_banner,
            bundle_cards,
            instance_rows,
            instances_state,
            defs: roc_defs,
            console_timers,
            adt_catalog,
        },
    )
}

fn is_manifest_nav_item_active(active_path: &str, item_path: &str, home_path: &str) -> bool {
    let prefix = if item_path == "/" {
        String::new()
    } else {
        format!("{}/", item_path.trim_end_matches('/'))
    };
    active_path == item_path
        || (active_path == "/" && item_path == home_path)
        || (!prefix.is_empty() && active_path.starts_with(&prefix))
}

#[cfg(test)]
mod tests {
    use super::is_manifest_nav_item_active;

    #[test]
    fn manifest_nav_active_matches_exact_home_and_nested_subroutes() {
        assert!(is_manifest_nav_item_active("/catalog", "/catalog", "/home"));
        assert!(is_manifest_nav_item_active(
            "/catalog/orders.live",
            "/catalog",
            "/home"
        ));
        assert!(is_manifest_nav_item_active(
            "/catalog/orders.live/schema",
            "/catalog",
            "/home"
        ));
        assert!(is_manifest_nav_item_active("/", "/home", "/home"));
        assert!(is_manifest_nav_item_active("/", "/", "/home"));

        assert!(!is_manifest_nav_item_active(
            "/catalog/orders.live",
            "/",
            "/home"
        ));
        assert!(!is_manifest_nav_item_active(
            "/catalog-archive",
            "/catalog",
            "/home"
        ));
        assert!(!is_manifest_nav_item_active("/ops", "/catalog", "/home"));
    }
}
