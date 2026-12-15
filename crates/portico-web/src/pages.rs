//! Manifest-driven generic SSR page renderer for vertical slices.
//!
//! Any vertical slice discovered in `slices/*/portico-slice.json` automatically gets:
//! - Every Portal screen route declared in `navigation.routes[]` (static or `:param`),
//!   matched via `PlatformKernel::resolve_page_route`
//! - A canonical preview route at `/s/{slice_id}` via `PlatformKernel::page_route_for_slice`
//! - Automatic multi-runtime widget composition (`render-slot` with live SSR hydration,
//!   `roc-wc` / `scoped-wc` custom elements with dynamic attribute binding, and
//!   Tier 3 sandboxed `iframe` slots)

use std::fmt::Write as _;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Redirect, Response};
use portico_core::{CompositionPolicy, WidgetRuntime, WidgetSpec};
use portico_kernel::ManifestPageRoute;

use crate::handlers::{PageQuery, PortalState, parse_mfe_override};
use crate::persona::resolve_active_persona;
use crate::principal::ResolvedPrincipal;
use crate::proxy::fetch_render_slot_ssr_html;
use crate::views::{ShellParams, html_escape, render_portal_shell};

fn slot_title_for(page: &ManifestPageRoute, widget: &WidgetSpec, portal_ui_debug: bool) -> String {
    if !portal_ui_debug {
        return if page.manifest.widgets.len() == 1 {
            page.page_title.clone()
        } else {
            format!("{} · {}", page.page_title, widget.id)
        };
    }
    let runtime_label = match widget.runtime {
        WidgetRuntime::RenderSlot => format!(
            "{} HTMX/Datastar Render Slot (SSR Hydrated)",
            page.manifest.implementation.as_str().to_uppercase()
        ),
        WidgetRuntime::RocWc => "Pure Roc Web Component".to_owned(),
        WidgetRuntime::ScopedWc => "Tier 2 Scoped Web Component".to_owned(),
        WidgetRuntime::Iframe => "Tier 3 Sandboxed Iframe".to_owned(),
    };
    if page.manifest.widgets.len() == 1 {
        format!("{} · {runtime_label}", page.page_title)
    } else {
        format!("{} · {} ({runtime_label})", page.page_title, widget.id)
    }
}

fn build_widget_element_attrs(
    widget: &WidgetSpec,
    page: &ManifestPageRoute,
    principal_slug: &str,
    sym: &str,
    ven: &str,
) -> String {
    let mut attrs = String::new();
    let declared = &widget.attrs;

    let append_attr = |buf: &mut String, name: &str, value: &str| {
        let _ = write!(buf, r#" {name}="{}""#, html_escape(value));
    };

    if declared.is_empty() {
        append_attr(&mut attrs, "principal", principal_slug);
        append_attr(&mut attrs, "symbol", sym);
        append_attr(&mut attrs, "channel", "default");
        append_attr(&mut attrs, "display-mode", "compact");
    } else {
        for attr in declared {
            match attr.as_str() {
                "principal" => append_attr(&mut attrs, "principal", principal_slug),
                "symbol" => append_attr(&mut attrs, "symbol", sym),
                "venue" => append_attr(&mut attrs, "venue", ven),
                "channel" => append_attr(&mut attrs, "channel", "default"),
                "display-mode" => append_attr(&mut attrs, "display-mode", "compact"),
                "api-base" => append_attr(&mut attrs, "api-base", ""),
                other => {
                    if let Some(val) = page.params.get(other) {
                        append_attr(&mut attrs, other, val);
                    }
                }
            }
        }
    }

    // Bind any dynamic route `:param` not already explicitly declared in `widget.attrs`.
    for (k, v) in &page.params {
        if !declared.iter().any(|a| a == k) {
            let safe_key: String = k
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            if !safe_key.is_empty() {
                let _ = write!(attrs, r#" data-param-{safe_key}="{}""#, html_escape(v));
            }
        }
    }

    attrs
}

async fn render_manifest_page_body(
    state: &PortalState,
    page: &ManifestPageRoute,
    resolved: &ResolvedPrincipal,
    sym: &str,
    ven: &str,
) -> String {
    let slice_id = page.slice_id.as_str();
    let principal_slug = resolved.principal_slug.as_str();
    let sym = if sym.is_empty() { "ALL" } else { sym };
    let ven = if ven.is_empty() { "ALL" } else { ven };
    let mount_path = page.manifest.service.mount_path.trim_end_matches('/');

    let mut section_params = String::new();
    for (k, v) in &page.params {
        let safe_key: String = k
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        if !safe_key.is_empty() {
            let _ = write!(
                section_params,
                r#" data-route-{safe_key}="{}""#,
                html_escape(v)
            );
        }
    }

    let mut body = format!(
        r#"<section class="portico-grid" data-screen="{screen}" data-slice="{slice}" data-manifest-page="true" data-composition="{comp}"{section_params}>"#,
        screen = html_escape(&page.route.screen),
        slice = html_escape(slice_id),
        comp = page.route.composition.as_str(),
    );

    if page.manifest.widgets.is_empty() {
        body.push('\n');
        body.push_str(
            &crate::generated::shell_views::render_manifest_empty_card_html(
                crate::generated::shell_views::ManifestEmptyCardModel {
                    title: page.page_title.clone(),
                    slice_id: slice_id.to_owned(),
                    pattern: page.route.pattern.as_str().to_owned(),
                },
            ),
        );
    }

    let has_render_slot = page
        .manifest
        .widgets
        .iter()
        .any(|w| w.runtime == WidgetRuntime::RenderSlot);
    let shared_ssr_html = if has_render_slot {
        Some(fetch_render_slot_ssr_html(state, slice_id, resolved, sym).await)
    } else {
        None
    };

    for widget in &page.manifest.widgets {
        let cols = if page.manifest.widgets.len() == 1 {
            12
        } else {
            widget
                .sizing
                .min_cols
                .clamp(crate::constants::GRID_MIN_COLS, crate::constants::GRID_MAX_COLS)
        };
        let zoomable = if widget.sizing.zoomable {
            "true"
        } else {
            "false"
        };
        let title = slot_title_for(page, widget, state.is_portal_ui_debug_enabled(resolved));
        let tile_id = format!("{slice_id}-{}", widget.id);

        match widget.runtime {
            WidgetRuntime::RenderSlot => {
                let ssr_html = shared_ssr_html.as_deref().unwrap_or("");
                let sse_url = format!("{mount_path}/sse");
                let mut extra_param_attrs = String::new();
                for (k, v) in &page.params {
                    let safe_key: String = k
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' {
                                c.to_ascii_lowercase()
                            } else {
                                '-'
                            }
                        })
                        .collect();
                    if !safe_key.is_empty() {
                        let _ = write!(
                            extra_param_attrs,
                            r#" data-param-{safe_key}="{}""#,
                            html_escape(v)
                        );
                    }
                }
                let _ = write!(
                    body,
                    r#"
  <portico-slot
    tile-id="{tile_id}"
    widget-id="{widget_id}"
    title="{title}"
    runtime="render-slot"
    zoomable="{zoomable}"
    channel="default"
    style="--portico-cols: {cols}"
  >
    <portico-render-slot
      src="{entry}"
      sse="{sse}"
      principal="{p}"
      symbol="{sym}"
      channel="default"
      display-mode="compact"{extra_param_attrs}
    >
      <template data-pt-ssr>{ssr_html}</template>
    </portico-render-slot>
  </portico-slot>"#,
                    tile_id = html_escape(&tile_id),
                    widget_id = html_escape(&widget.id),
                    title = html_escape(&title),
                    entry = html_escape(&widget.entry),
                    sse = html_escape(&sse_url),
                    p = html_escape(principal_slug),
                    sym = html_escape(sym),
                );
            }
            WidgetRuntime::Iframe => {
                let sep = if widget.entry.contains('?') { "&" } else { "?" };
                let iframe_src = format!(
                    "{}{sep}principal={}&symbol={}",
                    widget.entry, principal_slug, sym
                );
                let _ = write!(
                    body,
                    r#"
  <portico-iframe-slot
    tile-id="{tile_id}"
    widget-id="{widget_id}"
    title="{title}"
    runtime="iframe"
    zoomable="{zoomable}"
    channel="default"
    style="--portico-cols: {cols}"
  >
    <iframe
      class="portico-iframe"
      sandbox="allow-scripts allow-same-origin"
      src="{iframe_src}"
      title="{title}"
    ></iframe>
  </portico-iframe-slot>"#,
                    tile_id = html_escape(&tile_id),
                    widget_id = html_escape(&widget.id),
                    title = html_escape(&title),
                    iframe_src = html_escape(&iframe_src),
                );
            }
            WidgetRuntime::RocWc | WidgetRuntime::ScopedWc => {
                let attrs = build_widget_element_attrs(widget, page, principal_slug, sym, ven);
                let tag = html_escape(widget.tag.as_str());
                let _ = write!(
                    body,
                    r#"
  <portico-slot
    tile-id="{tile_id}"
    widget-id="{widget_id}"
    title="{title}"
    runtime="{runtime}"
    zoomable="{zoomable}"
    channel="default"
    style="--portico-cols: {cols}"
  >
    <{tag}{attrs}></{tag}>
  </portico-slot>"#,
                    tile_id = html_escape(&tile_id),
                    widget_id = html_escape(&widget.id),
                    title = html_escape(&title),
                    runtime = widget.runtime.as_str(),
                );
            }
        }
    }

    body.push_str("\n</section>");
    body
}

async fn render_resolved_manifest_page(
    state: &PortalState,
    page: &ManifestPageRoute,
    active_path: &str,
    resolved: &ResolvedPrincipal,
    q: &PageQuery,
) -> Html<String> {
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let top_nav = state
        .registry
        .top_nav_for_with(&live_eval, resolved, &revocations);
    let nav = state
        .registry
        .side_nav_for_with(&live_eval, resolved, &revocations);
    let audit_count = state.audit.snapshot().len();
    let sym = q.symbol.as_deref().unwrap_or("ALL");
    let ven = q.venue.as_deref().unwrap_or("ALL");
    let mfe_override = parse_mfe_override(q.mfe_override.as_deref());

    let body = render_manifest_page_body(state, page, resolved, sym, ven).await;
    let import_map = state.kernel.build_import_map_json();
    let dev_principals = state.dev_principals();
    let shell_config = state.effective_shell_config();
    let extra_widgets = state.extension.extra_widget_entries();
    let extra_nav_items = state.extension.extra_nav_items(state, resolved);
    let persona_metas = state.extension.persona_experiences();
    let active_persona_short = resolve_active_persona(&persona_metas, resolved, None)
        .ok()
        .map(|choice| choice.active.short_label);
    let open_workflow_tasks = state.open_workflow_task_count_for(resolved);
    let notification_count = crate::handlers::notification_count_for_principal(state, resolved);
    let has_workflows = state.has_registered_workflows(&resolved.tenant_id);
    let feature_flags = state.feature_flags().evaluate_all_for(resolved);

    let breadcrumb_dynamic = if sym != "ALL"
        && page
            .route
            .breadcrumb
            .as_ref()
            .and_then(|bc| bc.dynamic_title_topic.as_ref())
            .is_some()
    {
        sym.to_owned()
    } else if !page.params.is_empty() {
        page.params
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" · ")
    } else {
        page.route
            .breadcrumb
            .as_ref()
            .map_or_else(|| page.slice_id.as_str().to_owned(), |bc| bc.label.clone())
    };

    Html(render_portal_shell(&ShellParams {
        brand: &state.brand,
        dev_principals: &dev_principals,
        shell_config: &shell_config,
        feature_flags: &feature_flags,
        can_use_dev_harness: state.can_use_dev_harness(resolved),
        portal_ui_debug: state.is_portal_ui_debug_enabled(resolved),
        extra_widget_entries: &extra_widgets,
        extra_nav_items: &extra_nav_items,
        active_path,
        page_title: &page.page_title,
        breadcrumb_group: &page.breadcrumb_group,
        breadcrumb_page: &page.breadcrumb_page,
        breadcrumb_dynamic: &breadcrumb_dynamic,
        composition: page.route.composition,
        resolved,
        obo_revoked: state.is_principal_obo_revoked(resolved),
        top_nav: &top_nav,
        nav_groups: &nav,
        audit_count,
        persona_metas: &persona_metas,
        active_persona_short: active_persona_short.as_deref(),
        open_workflow_tasks,
        notification_count,
        has_workflows,
        registry: &state.registry,
        import_map_json: &import_map,
        asset_v: state.boot_v,
        mfe_override: mfe_override.as_ref(),
        body_html: &body,
    }))
}

fn render_not_found_page(
    state: &PortalState,
    path: &str,
    resolved: &ResolvedPrincipal,
) -> Response {
    let revocations = state.revocation_store();
    let live_eval = state.live_evaluator();
    let top_nav = state
        .registry
        .top_nav_for_with(&live_eval, resolved, &revocations);
    let nav = state
        .registry
        .side_nav_for_with(&live_eval, resolved, &revocations);
    let audit_count = state.audit.snapshot().len();
    let import_map = state.kernel.build_import_map_json();
    let dev_principals = state.dev_principals();
    let shell_config = state.effective_shell_config();
    let extra_widgets = state.extension.extra_widget_entries();
    let extra_nav_items = state.extension.extra_nav_items(state, resolved);
    let persona_metas = state.extension.persona_experiences();
    let active_persona_short = resolve_active_persona(&persona_metas, resolved, None)
        .ok()
        .map(|choice| choice.active.short_label);
    let open_workflow_tasks = state.open_workflow_task_count_for(resolved);
    let notification_count = crate::handlers::notification_count_for_principal(state, resolved);
    let has_workflows = state.has_registered_workflows(&resolved.tenant_id);
    let feature_flags = state.feature_flags().evaluate_all_for(resolved);

    let known_routes: Vec<crate::generated::shell_views::KnownRouteItem> = state
        .kernel
        .manifests()
        .into_iter()
        .flat_map(|m| {
            let sid = m.id.as_str().to_owned();
            if m.navigation.routes.is_empty() {
                vec![(sid.clone(), format!("/s/{sid}"))]
            } else {
                m.navigation
                    .routes
                    .into_iter()
                    .map(|r| (sid.clone(), r.pattern.as_str().to_owned()))
                    .collect()
            }
        })
        .map(|(slice_id, pattern)| crate::generated::shell_views::KnownRouteItem {
            href: format!("{pattern}?principal={}", resolved.principal_slug),
            slice_id,
            pattern,
        })
        .collect();

    let body = crate::generated::shell_views::render_not_found_card_html(
        crate::generated::shell_views::RouteNotFoundModel {
            path: path.to_owned(),
            known_routes,
        },
    );

    let html = render_portal_shell(&ShellParams {
        brand: &state.brand,
        dev_principals: &dev_principals,
        shell_config: &shell_config,
        feature_flags: &feature_flags,
        can_use_dev_harness: state.can_use_dev_harness(resolved),
        portal_ui_debug: state.is_portal_ui_debug_enabled(resolved),
        extra_widget_entries: &extra_widgets,
        extra_nav_items: &extra_nav_items,
        active_path: path,
        page_title: "Route Not Found",
        breadcrumb_group: "Portal",
        breadcrumb_page: "404 Not Found",
        breadcrumb_dynamic: path,
        composition: CompositionPolicy::Fixed,
        resolved,
        obo_revoked: state.is_principal_obo_revoked(resolved),
        top_nav: &top_nav,
        nav_groups: &nav,
        audit_count,
        persona_metas: &persona_metas,
        active_persona_short: active_persona_short.as_deref(),
        open_workflow_tasks,
        notification_count,
        has_workflows,
        registry: &state.registry,
        import_map_json: &import_map,
        asset_v: state.boot_v,
        mfe_override: None,
        body_html: &body,
    });

    (StatusCode::NOT_FOUND, Html(html)).into_response()
}

/// Canonical manifest-driven SSR preview route for any registered vertical slice (`/s/{slice_id}`).
pub async fn page_slice_by_id(
    State(state): State<PortalState>,
    Path(slice_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );

    let Some(page) = state.kernel.page_route_for_slice(&slice_id) else {
        return render_not_found_page(&state, &format!("/s/{slice_id}"), &resolved);
    };

    let active_path = page.route.pattern.as_str().to_owned();
    let slice_flag = format!("slice.{}", page.slice_id.as_str());
    if let Err(eval) = state.check_feature_flag(&slice_flag, &resolved) {
        return crate::feature_flags::render_feature_disabled_page(
            &state,
            &resolved,
            &eval,
            &active_path,
        );
    }
    render_resolved_manifest_page(&state, &page, &active_path, &resolved, &q)
        .await
        .into_response()
}

/// Fallback manifest-driven SSR page handler resolving ANY `navigation.routes[]` path
/// declared in any `slices/*/portico-slice.json` with zero static per-slice handlers.
///
/// When `/` is requested and neither the extension nor any slice declares `/`, redirects
/// to `brand.home_path` (default `/workspace`).
pub async fn page_manifest_route(
    State(state): State<PortalState>,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = state.resolve_page_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    );

    let path = uri.path();
    let Some(page) = state.kernel.resolve_page_route(path) else {
        if path == "/" {
            let target = if state.brand.home_path.is_empty() || state.brand.home_path == "/" {
                "/workspace"
            } else {
                state.brand.home_path.as_str()
            };
            let dest = match uri.query() {
                Some(qs) if !qs.is_empty() => format!("{target}?{qs}"),
                _ => target.to_owned(),
            };
            return Redirect::temporary(&dest).into_response();
        }
        return render_not_found_page(&state, path, &resolved);
    };

    let active_path = page.route.pattern.as_str().to_owned();
    let slice_flag = format!("slice.{}", page.slice_id.as_str());
    if let Err(eval) = state.check_feature_flag(&slice_flag, &resolved) {
        return crate::feature_flags::render_feature_disabled_page(
            &state,
            &resolved,
            &eval,
            &active_path,
        );
    }
    render_resolved_manifest_page(&state, &page, &active_path, &resolved, &q)
        .await
        .into_response()
}
