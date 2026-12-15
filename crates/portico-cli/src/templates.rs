//! Pure template builders for the `portico` CLI.
//!
//! Every `portico-slice.json` manifest is constructed via `portico_core::CapabilityManifest`
//! and serialized via `.to_json_pretty()` so generated manifests are valid by construction.
//! Every Cedar policy file is emitted in canonical syntax accepted by `portico_core::PolicySet::parse`
//! and locked to its owning slice namespace.

use std::collections::BTreeMap;

use portico_core::json::JsonValue;
use portico_core::{
    ActionName, AgentPolicy, BreadcrumbSpec, BusTopic, CapabilityManifest, CompositionPolicy,
    KafkaConsumeSpec, KafkaProduceSpec, KafkaSpec, NavItemSpec, NavigationSpec, PostgresSpec,
    RoleName, RoutePattern, RouteSpec, SearchDeepLinkWidget, SearchFacetSpec, SearchFieldSpec,
    SearchSpec, SecuritySpec, ServiceSpec, ServiceTransport, SliceId, SliceImpl, StorageSpec,
    TopicName, ValkeySpec, WidgetRuntime, WidgetSizing, WidgetSpec, WidgetTag,
};

use crate::planner::{
    ArrowMode, DeploySet, GenCapabilitySpec, GenKafkaSpec, GenRoleSpec, GenRpcSpec, GenSearchSpec,
    KafkaDirection, MountKind, NavGroup, ResourceSet, RpcProtocol, UiFramework, to_kebab_case,
    to_pascal_case, to_snake_case,
};

/// Constructs a canonical `WidgetSpec` for a widget inside `slice`.
///
/// When `portal_static_gen` is `true` and `runtime` is `WidgetRuntime::RocWc`, the widget
/// entry resolves to `/static/gen/<Module>.js` to match portal-root `roc-forge.toml` builds.
#[allow(clippy::too_many_arguments)]
pub fn build_widget_spec(
    tag: &WidgetTag,
    slice: &SliceId,
    runtime: WidgetRuntime,
    zoomable: bool,
    arrow_mode: Option<ArrowMode>,
    portal_static_gen: bool,
) -> WidgetSpec {
    let slice_str = slice.as_str();
    let pascal_slice = to_pascal_case(slice_str);
    let module_name = to_pascal_case(tag.as_str());
    let view_action =
        ActionName::parse(format!("Action::View{pascal_slice}")).expect("valid action");

    let (widget_id, effective_tag, attrs) = if runtime == WidgetRuntime::RenderSlot {
        (
            format!("{}-slot", to_kebab_case(slice_str)),
            WidgetTag::parse("portico-render-slot").expect("valid constant render-slot tag"),
            vec![
                "src".to_owned(),
                "sse".to_owned(),
                "principal".to_owned(),
                "channel".to_owned(),
                "display-mode".to_owned(),
            ],
        )
    } else {
        let stripped = tag.as_str().strip_prefix("portico-").unwrap_or(tag.as_str());
        let id = if stripped.is_empty() {
            tag.as_str().to_owned()
        } else {
            stripped.to_owned()
        };
        let mut attrs = vec!["entity-id".to_owned(), "api-base".to_owned()];
        if zoomable {
            attrs.push("display-mode".to_owned());
        }
        (id, tag.clone(), attrs)
    };

    let entry = match runtime {
        WidgetRuntime::Iframe => format!("/mfe/{slice_str}/iframe/{}.html", tag.as_str()),
        WidgetRuntime::RenderSlot => format!("/mfe/{slice_str}/fragment"),
        WidgetRuntime::RocWc if portal_static_gen => format!("/static/gen/{module_name}.js"),
        WidgetRuntime::RocWc | WidgetRuntime::ScopedWc => {
            format!("/mfe/{slice_str}/static/{module_name}.js")
        }
    };

    let mut require = vec![view_action];
    if let Some(mode) = arrow_mode {
        let arrow_action = ActionName::parse(mode.cedar_action()).expect("valid arrow action");
        if !require.contains(&arrow_action) {
            require.push(arrow_action);
        }
    }

    WidgetSpec {
        id: widget_id,
        runtime,
        tag: effective_tag,
        entry,
        require,
        sizing: WidgetSizing {
            zoomable,
            min_cols: 4,
            preferred_height: "340px".to_owned(),
        },
        attrs,
        commands: vec![
            BusTopic::parse(format!("portico.cmd.v1.approve_{slice_str}")).expect("valid cmd topic"),
        ],
        events_emitted: vec![
            BusTopic::parse(format!("portico.event.v1.{slice_str}_updated"))
                .expect("valid event topic"),
            BusTopic::parse("portico.event.v1.toast").expect("valid toast topic"),
        ],
        events_consumed: vec![
            BusTopic::parse("portico.event.v1.role_changed").expect("valid role event"),
        ],
        persona_affinities: vec![],
    }
}

/// Constructs a canonical, fitness-compliant `CapabilityManifest` using `portico-core` ADTs.
#[allow(clippy::too_many_arguments)]
pub fn build_slice_manifest(
    slice_id: &SliceId,
    lang: SliceImpl,
    transport: ServiceTransport,
    resources: ResourceSet,
    screen: CompositionPolicy,
    nav_group: NavGroup,
    agent_obo: bool,
    widget: Option<(&WidgetTag, WidgetRuntime, bool, &str)>,
) -> CapabilityManifest {
    let kebab = to_kebab_case(slice_id.as_str());
    let pascal = to_pascal_case(slice_id.as_str());
    let view_action = ActionName::parse(format!("Action::View{pascal}")).expect("valid action");
    let approve_action =
        ActionName::parse(format!("Action::Approve{pascal}")).expect("valid action");
    let export_action = ActionName::parse("Action::Export").expect("valid constant action");

    let upstream = match transport {
        ServiceTransport::InProcess => None,
        ServiceTransport::Http
        | ServiceTransport::ConnectRpc
        | ServiceTransport::Grpc
        | ServiceTransport::ArrowFlight => {
            Some(format!("http://{kebab}-svc.internal:8080"))
        }
    };

    let service = ServiceSpec {
        transport,
        upstream,
        mount_path: slice_id.mount_path(),
        health_path: "/healthz".to_owned(),
        route_actions: BTreeMap::new(),
    };

    let storage = StorageSpec {
        postgres: resources.postgres.then(|| PostgresSpec {
            schema: slice_id.postgres_schema(),
            migrations_dir: "./migrations".to_owned(),
            outbox: resources.kafka,
        }),
        valkey: resources.valkey.then(|| ValkeySpec {
            prefix: slice_id.valkey_prefix(),
            features: vec![
                "cache".to_owned(),
                "pubsub".to_owned(),
                "idempotency".to_owned(),
            ],
        }),
    };

    let messaging = if resources.kafka {
        KafkaSpec {
            produces: vec![KafkaProduceSpec {
                topic: TopicName::parse(slice_id.kafka_topic("updated", 1))
                    .expect("valid produced topic"),
                key_field: "entity_id".to_owned(),
                schema: format!("./schemas/{}_updated.v1.proto", slice_id.as_str()),
                delivery: if resources.postgres {
                    "outbox".to_owned()
                } else {
                    "direct".to_owned()
                },
            }],
            consumes: vec![KafkaConsumeSpec {
                topic: TopicName::parse("portico.catalog.dataset.updated.v1")
                    .expect("valid consumed topic"),
                group_id: format!("portico.cg.{}.sync", slice_id.as_str()),
                handler: "on_dataset_updated".to_owned(),
                dlq: TopicName::parse(slice_id.kafka_dlq()).expect("valid dlq topic"),
                idempotency: if resources.postgres {
                    "postgres".to_owned()
                } else {
                    "valkey".to_owned()
                },
            }],
        }
    } else {
        KafkaSpec::default()
    };

    let human_approval_actions = if agent_obo {
        vec![approve_action.clone(), export_action]
    } else {
        Vec::new()
    };

    let security = SecuritySpec {
        cedar_policies: format!("./policies/{}.cedar", slice_id.as_str()),
        namespace: slice_id.as_str().to_owned(),
        agent_policy: AgentPolicy {
            allow_autonomous: false,
            allow_obo: agent_obo,
            human_approval_actions,
        },
    };

    let route_base = format!("/{}/{kebab}", nav_group.route_prefix());
    let detail_pattern =
        RoutePattern::parse(format!("{route_base}/:id")).expect("valid route pattern");
    let list_route = RoutePattern::parse(&route_base).expect("valid route pattern");

    let navigation = NavigationSpec {
        top_nav: Vec::new(),
        side_nav: vec![NavItemSpec {
            group: nav_group.as_str().to_owned(),
            group_order: nav_group.group_order(),
            id: kebab.clone(),
            label: human_title(slice_id.as_str()),
            icon: nav_group.default_icon().to_owned(),
            path: list_route,
            order: 10,
            badge_topic: Some(
                BusTopic::parse(format!("portico.event.v1.{}_pending_count", slice_id.as_str()))
                    .expect("valid badge topic"),
            ),
            require: vec![view_action.clone()],
        }],
        routes: vec![RouteSpec {
            pattern: detail_pattern,
            screen: format!("{kebab}-detail"),
            composition: screen,
            breadcrumb: Some(BreadcrumbSpec {
                parent: Some(kebab.clone()),
                label: "{id}".to_owned(),
                dynamic_title_topic: Some(
                    BusTopic::parse("portico.event.v1.route_meta").expect("valid constant topic"),
                ),
            }),
        }],
    };

    let widgets = widget
        .map(|(tag, runtime, zoomable, module_name)| {
            let (widget_id, effective_tag, attrs) = if runtime == WidgetRuntime::RenderSlot {
                (
                    format!("{kebab}-slot"),
                    WidgetTag::parse("portico-render-slot").expect("valid constant render-slot tag"),
                    vec![
                        "src".to_owned(),
                        "sse".to_owned(),
                        "principal".to_owned(),
                        "symbol".to_owned(),
                        "channel".to_owned(),
                        "display-mode".to_owned(),
                    ],
                )
            } else {
                let mut attrs = vec!["entity-id".to_owned(), "api-base".to_owned()];
                if zoomable {
                    attrs.push("display-mode".to_owned());
                }
                (format!("{kebab}-card"), tag.clone(), attrs)
            };
            let entry = match runtime {
                WidgetRuntime::Iframe => format!("/mfe/{}/iframe/{}.html", slice_id.as_str(), tag.as_str()),
                WidgetRuntime::RenderSlot => format!("/mfe/{}/fragment", slice_id.as_str()),
                WidgetRuntime::RocWc | WidgetRuntime::ScopedWc => {
                    format!("/mfe/{}/static/{module_name}.js", slice_id.as_str())
                }
            };
            vec![WidgetSpec {
                id: widget_id,
                runtime,
                tag: effective_tag,
                entry,
                require: vec![view_action.clone()],
                sizing: WidgetSizing {
                    zoomable,
                    min_cols: 4,
                    preferred_height: "340px".to_owned(),
                },
                attrs,
                commands: vec![
                    BusTopic::parse(format!("portico.cmd.v1.approve_{}", slice_id.as_str()))
                        .expect("valid cmd topic"),
                ],
                events_emitted: vec![
                    BusTopic::parse(format!("portico.event.v1.{}_updated", slice_id.as_str()))
                        .expect("valid event topic"),
                    BusTopic::parse("portico.event.v1.toast").expect("valid toast topic"),
                ],
                events_consumed: vec![
                    BusTopic::parse("portico.event.v1.role_changed").expect("valid role event"),
                ],
                persona_affinities: vec![],
            }]
        })
        .unwrap_or_default();

    let search = resources.qdrant.then(|| {
        let mut widget_attrs = BTreeMap::new();
        widget_attrs.insert("entity-id".to_owned(), "{id}".to_owned());
        SearchSpec {
            entity_type: slice_id.as_str().to_owned(),
            display_name: human_title(slice_id.as_str()),
            kafka_topic: TopicName::parse(format!("portico.search.{}.v1", slice_id.as_str()))
                .expect("valid search topic"),
            snapshot_path: "/internal/search/snapshot".to_owned(),
            fields: vec![
                SearchFieldSpec {
                    name: "title".to_owned(),
                    source: "title".to_owned(),
                    dense: true,
                    sparse: true,
                    boost: 3.0,
                },
                SearchFieldSpec {
                    name: "body".to_owned(),
                    source: "summary".to_owned(),
                    dense: true,
                    sparse: true,
                    boost: 1.0,
                },
                SearchFieldSpec {
                    name: "keywords".to_owned(),
                    source: "entity_id".to_owned(),
                    dense: false,
                    sparse: true,
                    boost: 2.0,
                },
            ],
            facets: vec![
                SearchFacetSpec {
                    name: "status".to_owned(),
                    facet_type: "keyword".to_owned(),
                    label: "Status".to_owned(),
                },
                SearchFacetSpec {
                    name: "updated_at".to_owned(),
                    facet_type: "datetime".to_owned(),
                    label: "Updated".to_owned(),
                },
            ],
            acl_action: view_action,
            deep_link_route: RoutePattern::parse(format!("{route_base}/{{id}}"))
                .expect("valid deep-link route"),
            deep_link_widget: Some(SearchDeepLinkWidget {
                mfe: format!("{kebab}-card"),
                attrs: widget_attrs,
            }),
            drawer_supported: true,
        }
    });

    CapabilityManifest {
        schema_version: "1.0".to_owned(),
        id: slice_id.clone(),
        version: "0.1.0".to_owned(),
        implementation: lang,
        service,
        storage,
        messaging,
        security,
        navigation,
        widgets,
        search,
    }
}

/// Renders a namespace-locked Cedar policy file accepted by `portico_core::PolicySet::parse`.
pub fn render_cedar_policy(
    slice: &SliceId,
    roles: &[RoleName],
    agent_obo: bool,
    human_approval_actions: &[ActionName],
) -> String {
    let ns = slice.as_str();
    let pascal = to_pascal_case(ns);
    let role_clause = format_cedar_roles(roles);

    let mut out = format!(
        "// Slice-owned Cedar authorization policies for `{ns}`.\n\
// Namespace-locked: all `permit` rules MUST scope to `resource.namespace == \"{ns}\"`.\n\n\
@id(\"{ns}-read-access\")\n\
permit(\n\
    {role_clause},\n\
    action in [Action::\"View{pascal}\", Action::\"QueryPaged\", Action::\"ViewDetail\"],\n\
    resource\n\
) when {{\n\
    resource.namespace == \"{ns}\"\n\
}};\n\n\
@id(\"{ns}-owner-approve\")\n\
permit(\n\
    principal in Role::\"data_owner\",\n\
    action in [Action::\"Approve{pascal}\", Action::\"Export\"],\n\
    resource\n\
) when {{\n\
    resource.namespace == \"{ns}\"\n\
}};\n"
    );

    if agent_obo {
        let approval_list = if human_approval_actions.is_empty() {
            format!("Action::\"Approve{pascal}\", Action::\"Export\"")
        } else {
            human_approval_actions
                .iter()
                .map(|a| format!("Action::\"{}\"", a.short_name()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "\n// AI Agent On-Behalf-Of (OBO) least-privilege guardrails:\n\
// Agents may act ONLY with explicit human-in-the-loop approval on sensitive mutations.\n\
@id(\"{ns}-forbid-agent-unapproved-mutations\")\n\
forbid(\n\
    principal is Agent,\n\
    action in [{approval_list}],\n\
    resource\n\
) when {{\n\
    context.is_agent == true &&\n\
    context.has_human_approval == false\n\
}};\n"
        ));
    }

    out
}

/// Renders a standalone Cedar policy snippet for `portico g capability`.
pub fn render_capability_cedar(
    slice: &SliceId,
    action: &ActionName,
    roles: &[RoleName],
    agent_obo: bool,
    require_human_approval: bool,
) -> String {
    let ns = slice.as_str();
    let short = action.short_name();
    let snake = to_snake_case(short);
    let role_clause = format_cedar_roles(roles);

    let mut out = format!(
        "// Capability policy for `{ns}::{short}`.\n\
@id(\"{ns}-permit-{snake}\")\n\
permit(\n\
    {role_clause},\n\
    action == Action::\"{short}\",\n\
    resource\n\
) when {{\n\
    resource.namespace == \"{ns}\"\n\
}};\n"
    );

    if agent_obo && require_human_approval {
        out.push_str(&format!(
            "\n@id(\"{ns}-forbid-agent-{snake}-without-approval\")\n\
forbid(\n\
    principal is Agent,\n\
    action == Action::\"{short}\",\n\
    resource\n\
) when {{\n\
    context.is_agent == true &&\n\
    context.has_human_approval == false\n\
}};\n"
        ));
    } else if !agent_obo {
        out.push_str(&format!(
            "\n@id(\"{ns}-forbid-agent-{snake}\")\n\
forbid(\n\
    principal is Agent,\n\
    action == Action::\"{short}\",\n\
    resource\n\
) when {{\n\
    context.is_agent == true\n\
}};\n"
        ));
    }

    out
}

/// Renders workspace root `main.roc` pointing `web` to the compiler-generated
/// native Roc 0.1.0 stdlib package under `target/roc-forge/std/main.roc`.
pub fn render_workspace_main_roc() -> String {
    r#"# Workspace-wide native Roc 0.1.0 package manifest.
# Points `web` to the compiler-generated FFI stubs under `target/roc-forge/std/` (generated on demand
# by `roc-forge stubs . --portico` or any `roc-forge build` / `roc-forge check` / `roc-forge watch` run).
# Native `roc check`, `roc test`, and Roc IDE/LSP automatically discover this file from any slice.
package [] {
    web: "./target/roc-forge/std/main.roc",
}
"#
    .to_owned()
}

/// Renders `.gitignore` excluding compiler-generated `target/` stubs and build artifacts.
pub fn render_gitignore() -> String {
    "\
# Compiler-generated Roc stdlib stubs (`roc-forge stubs . --portico`) and build outputs
target/
static/gen/
node_modules/
.DS_Store
"
    .to_owned()
}

/// Renders pure Roc 0.1.0 `<Slice>Views.roc` using `web.Html` + `web.Attr` for zero-JS SSR
/// and Datastar/HTMX keyed morphing fragments (`roc-forge build --emit=rs`).
pub fn render_views_roc(slice: &SliceId) -> String {
    let ns = slice.as_str();
    let pascal = to_pascal_case(ns);
    let kebab = to_kebab_case(ns);
    let title = human_title(ns);

    format!(
        "# Pure Roc 0.1.0 SSR & Datastar/HTMX Hypermedia Views for `{ns}` ({title}).\n\
# Transpile to Rust SSR with:\n\
#   roc-forge build ui/{pascal}Views.roc --emit=rs --out src/generated\n\
# Render in Axum via `portico_web::FragmentHtml::new(render_list_html(&model)).with_swap(\"morph\")`.\n\n\
import web.Attr\n\
import web.Html\n\n\
{pascal}Views :: {{}}.{{\n\
    ViewItem : {{\n\
        id : Str,\n\
        title : Str,\n\
        status : Str,\n\
        updated_at : Str,\n\
    }}\n\n\
    ListModel : {{\n\
        query : Str,\n\
        total : I64,\n\
        items : List(ViewItem),\n\
    }}\n\n\
    view_item_card : ViewItem -> Html.VNode(msg)\n\
    view_item_card = |item| {{\n\
        tone =\n\
            if item.status == \"Approved\" {{\n\
                \"pill pill-success\"\n\
            }} else if item.status == \"Rejected\" {{\n\
                \"pill pill-danger\"\n\
            }} else {{\n\
                \"pill pill-warning\"\n\
            }}\n\
        Html.article(\n\
            [\n\
                Attr.class(\"portico-card\"),\n\
                Attr.hm_key(item.id),\n\
            ],\n\
            [\n\
                Html.header(\n\
                    [Attr.class(\"portico-card-head\")],\n\
                    [\n\
                        Html.strong([], [Html.text(item.title)]),\n\
                        Html.span([Attr.class(tone)], [Html.text(item.status)]),\n\
                    ],\n\
                ),\n\
                Html.div(\n\
                    [Attr.class(\"portico-card-meta\")],\n\
                    [Html.text(\"ID: ${{item.id}} · Updated: ${{item.updated_at}}\")],\n\
                ),\n\
            ],\n\
        )\n\
    }}\n\n\
    view_list : ListModel -> Html.VNode(msg)\n\
    view_list = |model| {{\n\
        body =\n\
            if List.is_empty(model.items) {{\n\
                [Html.p([Attr.class(\"portico-empty\")], [Html.text(\"No {title} items matched your filter.\")])]\n\
            }} else {{\n\
                List.map(model.items, view_item_card)\n\
            }}\n\
        Html.div(\n\
            [\n\
                Attr.id(\"{kebab}-list-region\"),\n\
                Attr.data(\"{kebab}-roc-ssr\", \"true\"),\n\
            ],\n\
            [\n\
                Html.div(\n\
                    [Attr.class(\"portico-filter-bar\")],\n\
                    [\n\
                        Html.input(\n\
                            [\n\
                                Attr.type_(\"search\"),\n\
                                Attr.name(\"q\"),\n\
                                Attr.value(model.query),\n\
                                Attr.placeholder(\"Filter {title}...\"),\n\
                                Attr.hm_get(\"/api/{kebab}/fragments/list\"),\n\
                                Attr.hm_target(\"#{kebab}-list-region\"),\n\
                                Attr.hm_swap(\"morph\"),\n\
                                Attr.hm_trigger(\"input delay:150ms, search\"),\n\
                                Attr.hm_push_url(\"q\"),\n\
                            ],\n\
                            [],\n\
                        ),\n\
                        Html.span(\n\
                            [Attr.class(\"pill\")],\n\
                            [Html.text(\"${{I64.to_str(model.total)}} items\")],\n\
                        ),\n\
                    ],\n\
                ),\n\
                Html.div([Attr.class(\"portico-card-grid\")], body),\n\
            ],\n\
        )\n\
    }}\n\n\
    render_list_html : ListModel -> Str\n\
    render_list_html = |model| Html.to_html(view_list(model))\n\n\
    expect {{\n\
        sample = {{\n\
            query: \"\",\n\
            total: 1,\n\
            items: [{{ id: \"item-1\", title: \"Sample <Record>\", status: \"Approved\", updated_at: \"2026-01-01\" }}],\n\
        }}\n\
        html = render_list_html(sample)\n\
        Str.contains(html, \"data-pt-get=\\\"/api/{kebab}/fragments/list\\\"\")\n\
            and Str.contains(html, \"Sample &lt;Record&gt;\")\n\
            and Str.contains(html, \"data-{kebab}-roc-ssr=\\\"true\\\"\")\n\
    }}\n\
}}\n"
    )
}

/// Renders pure Roc 0.1.0 `Domain.roc` with Wlaschin opaque capability `:=`,
/// `Cap(a) : [Granted(a), Denied(Str)]`, separation-of-duties `capabilities_for`,
/// and passing `expect` unit tests.
pub fn render_domain_roc(slice: &SliceId, agent_obo: bool) -> String {
    let ns = slice.as_str();
    let title = human_title(ns);
    let obo_note = if agent_obo {
        "AI Agent OBO enabled: human-in-the-loop approval required for mutations."
    } else {
        "Human-only direct approval workflow."
    };

    format!(
        "# Pure Roc 0.1.0 Domain Model & Wlaschin Capability Provider for `{ns}` ({title}).\n\
# {obo_note}\n\
# Zero Rust required — runs identically under native `roc test` and browser `roc-forge`.\n\n\
Domain :: {{}}.{{\n\
    # HATEOAS capability envelope consumed by Pure Roc UI widgets (zero role checks in UI).\n\
    Cap(a) : [Granted(a), Denied(Str)]\n\n\
    Status : [Pending, Approved, Rejected]\n\n\
    Entity : {{\n\
        id : Str,\n\
        title : Str,\n\
        requester : Str,\n\
        status : Status,\n\
    }}\n\n\
    # Platform Cedar grants passed into the domain boundary after OBO intersection.\n\
    SliceGrants : {{\n\
        can_view : Bool,\n\
        can_approve : Bool,\n\
        is_agent : Bool,\n\
        has_human_approval : Bool,\n\
        delegation_id : Str,\n\
    }}\n\n\
    # Private opaque Wlaschin capability: can ONLY be minted by `capabilities_for`.\n\
    ApproveCap := {{\n\
        entity_id : Str,\n\
        actor_id : Str,\n\
        delegation_id : Str,\n\
    }}\n\n\
    DomainCaps : {{\n\
        view : Cap(Str),\n\
        approve : Cap(ApproveCap),\n\
    }}\n\n\
    capabilities_for : Entity, Str, SliceGrants -> DomainCaps\n\
    capabilities_for = |entity, subject_id, grants| {{\n\
        view_cap =\n\
            if grants.can_view {{\n\
                Granted(entity.id)\n\
            }} else {{\n\
                Denied(\"Cedar policy denied view access for {ns}\")\n\
            }}\n\n\
        approve_cap =\n\
            if !grants.can_approve {{\n\
                Denied(\"Cedar policy denied approval action\")\n\
            }} else if grants.is_agent and !grants.has_human_approval {{\n\
                Denied(\"AI Agent OBO requires explicit human approval\")\n\
            }} else if entity.status != Pending {{\n\
                Denied(\"Only Pending items can be approved\")\n\
            }} else if entity.requester == subject_id {{\n\
                Denied(\"Separation of duties: requester cannot self-approve\")\n\
            }} else {{\n\
                Granted(ApproveCap.({{\n\
                    entity_id: entity.id,\n\
                    actor_id: subject_id,\n\
                    delegation_id: grants.delegation_id,\n\
                }}))\n\
            }}\n\n\
        {{ view: view_cap, approve: approve_cap }}\n\
    }}\n\n\
    # Executing an approval requires an unforgeable `ApproveCap` value.\n\
    apply_approval : Entity, ApproveCap -> Entity\n\
    apply_approval = |entity, ApproveCap.(cap)| {{\n\
        if cap.entity_id == entity.id {{\n\
            {{ ..entity, status: Approved }}\n\
        }} else {{\n\
            entity\n\
        }}\n\
    }}\n\n\
    cap_actor : ApproveCap -> Str\n\
    cap_actor = |ApproveCap.(cap)| cap.actor_id\n\n\
    status_label : Status -> Str\n\
    status_label = |status| match status {{\n\
        Pending => \"Pending\"\n\
        Approved => \"Approved\"\n\
        Rejected => \"Rejected\"\n\
    }}\n\n\
    pending_ids : List(Entity) -> List(Str)\n\
    pending_ids = |entities|\n\
        entities\n\
        |> List.keep_if(|e| e.status == Pending)\n\
        |> List.map(|e| e.id)\n\
}}\n\n\
expect {{\n\
    items = [\n\
        {{ id: \"req-1\", title: \"{title} #1\", requester: \"alice\", status: Pending }},\n\
        {{ id: \"req-2\", title: \"{title} #2\", requester: \"bob\", status: Approved }},\n\
    ]\n\
    Domain.pending_ids(items) == [\"req-1\"]\n\
}}\n\n\
expect {{\n\
    item = {{ id: \"req-1\", title: \"{title} #1\", requester: \"alice\", status: Pending }}\n\
    owner_grants = {{ can_view: True, can_approve: True, is_agent: False, has_human_approval: False, delegation_id: \"\" }}\n\
    caps = Domain.capabilities_for(item, \"bob\", owner_grants)\n\
    match caps.approve {{\n\
        Granted(cap) => {{\n\
            updated = Domain.apply_approval(item, cap)\n\
            updated.status == Approved and Domain.cap_actor(cap) == \"bob\"\n\
        }}\n\
        Denied(_) => False\n\
    }}\n\
}}\n\n\
expect {{\n\
    # Separation of duties prevents self-approval even when Cedar grants approval.\n\
    item = {{ id: \"req-2\", title: \"{title} #2\", requester: \"alice\", status: Pending }}\n\
    owner_grants = {{ can_view: True, can_approve: True, is_agent: False, has_human_approval: False, delegation_id: \"\" }}\n\
    caps = Domain.capabilities_for(item, \"alice\", owner_grants)\n\
    match caps.approve {{\n\
        Denied(_) => True\n\
        Granted(_) => False\n\
    }}\n\
}}\n\n\
expect {{\n\
    # AI Agent OBO without human approval is denied at the capability boundary.\n\
    item = {{ id: \"req-3\", title: \"{title} #3\", requester: \"alice\", status: Pending }}\n\
    agent_grants = {{ can_view: True, can_approve: True, is_agent: True, has_human_approval: False, delegation_id: \"obo-1\" }}\n\
    caps = Domain.capabilities_for(item, \"bob\", agent_grants)\n\
    match caps.approve {{\n\
        Denied(_) => True\n\
        Granted(_) => False\n\
    }}\n\
}}\n"
    )
}

/// Renders a dedicated pure Roc 0.1.0 capability module for `portico g capability`.
pub fn render_capability_roc(spec: &GenCapabilitySpec) -> String {
    let short = spec.action.short_name();
    let pascal = to_pascal_case(short);
    let snake = to_snake_case(short);
    let topic_comment = match spec.kind.bus_prefix() {
        Some(prefix) => format!("Control-Plane topic: `{prefix}.{snake}`"),
        None => "Pure calculation (no Control-Plane Bus topic)".to_owned(),
    };
    let require_hitl = if spec.require_human_approval {
        "True"
    } else {
        "False"
    };

    format!(
        "# Pure Roc 0.1.0 Wlaschin Capability for `{short}` in slice `{}`.\n\
# Kind: `{}` · {topic_comment}\n\n\
{pascal}Cap :: {{}}.{{\n\
    Cap(a) : [Granted(a), Denied(Str)]\n\n\
    Token := {{\n\
        entity_id : Str,\n\
        actor_id : Str,\n\
    }}\n\n\
    mint : Str, Str, Bool, Bool, Bool -> Cap(Token)\n\
    mint = |entity_id, actor_id, cedar_allowed, is_agent, has_human_approval| {{\n\
        needs_approval = {require_hitl}\n\
        if !cedar_allowed {{\n\
            Denied(\"Cedar denied action {short}\")\n\
        }} else if is_agent and needs_approval and !has_human_approval {{\n\
            Denied(\"Action {short} requires human-in-the-loop approval for AI agents\")\n\
        }} else {{\n\
            Granted(Token.({{ entity_id, actor_id }}))\n\
        }}\n\
    }}\n\n\
    target_id : Token -> Str\n\
    target_id = |Token.(t)| t.entity_id\n\
}}\n\n\
expect {{\n\
    match {pascal}Cap.mint(\"item-1\", \"bob\", True, False, False) {{\n\
        Granted(tok) => {pascal}Cap.target_id(tok) == \"item-1\"\n\
        Denied(_) => False\n\
    }}\n\
}}\n\n\
expect {{\n\
    match {pascal}Cap.mint(\"item-1\", \"bob\", False, False, False) {{\n\
        Denied(_) => True\n\
        Granted(_) => False\n\
    }}\n\
}}\n",
        spec.slice.as_str(),
        spec.kind.as_str(),
    )
}

/// Renders Pure Roc 0.1.0 `PorticoBus.roc` enforcing the 3-kind Control-Plane taxonomy
/// (`PorticoCmd :=`, `PorticoQuery :=`, `PorticoEvent :=`) with native `expect` tests.
pub fn render_portico_bus_roc() -> String {
    r#"# Pure Roc 0.1.0 Portico Control-Plane Bus Taxonomy (`PorticoCmd`, `PorticoQuery`, `PorticoEvent`).
# Distinct private opaque nominal types (`:=`) enforce separation at compile time:
# - `PorticoCmd`   (`portico.cmd.v1.*`)   -> Effectful imperative mutations with idempotency key
# - `PorticoQuery` (`portico.query.v1.*`) -> Read-only interrogative queries with explicit cache policy
# - `PorticoEvent` (`portico.event.v1.*`) -> Immutable past-tense domain events on a channel

PorticoBus :: {}.{
    CachePolicy : [None, Ttl(U64), PureContentAddressed]

    PorticoCmd := {
        topic : Str,
        idempotency_key : Str,
        payload_json : Str,
    }

    PorticoQuery := {
        topic : Str,
        cache_policy : CachePolicy,
        payload_json : Str,
    }

    PorticoEvent := {
        topic : Str,
        channel : Str,
        payload_json : Str,
    }

    cmd_prefix : Str
    cmd_prefix = "portico.cmd.v1."

    query_prefix : Str
    query_prefix = "portico.query.v1."

    event_prefix : Str
    event_prefix = "portico.event.v1."

    cmd_topic : Str -> Str
    cmd_topic = |name|
        if name.starts_with(cmd_prefix) {
            name
        } else {
            "${cmd_prefix}${name}"
        }

    query_topic : Str -> Str
    query_topic = |name|
        if name.starts_with(query_prefix) {
            name
        } else {
            "${query_prefix}${name}"
        }

    event_topic : Str -> Str
    event_topic = |name|
        if name.starts_with(event_prefix) {
            name
        } else {
            "${event_prefix}${name}"
        }

    is_cmd_topic : Str -> Bool
    is_cmd_topic = |topic| topic.starts_with(cmd_prefix)

    is_query_topic : Str -> Bool
    is_query_topic = |topic| topic.starts_with(query_prefix)

    is_event_topic : Str -> Bool
    is_event_topic = |topic| topic.starts_with(event_prefix)

    cmd : Str, Str, Str -> PorticoCmd
    cmd = |topic, idempotency_key, payload_json|
        PorticoCmd.({
            topic: cmd_topic(topic),
            idempotency_key,
            payload_json,
        })

    topic_of_cmd : PorticoCmd -> Str
    topic_of_cmd = |PorticoCmd.(c)| c.topic

    idempotency_key_of : PorticoCmd -> Str
    idempotency_key_of = |PorticoCmd.(c)| c.idempotency_key

    to_detail_json : PorticoCmd -> Str
    to_detail_json = |PorticoCmd.(c)|
        "{\"kind\":\"cmd\",\"topic\":\"${c.topic}\",\"idempotencyKey\":\"${c.idempotency_key}\",\"payload\":${c.payload_json}}"

    query : Str, CachePolicy, Str -> PorticoQuery
    query = |topic, cache_policy, payload_json|
        PorticoQuery.({
            topic: query_topic(topic),
            cache_policy,
            payload_json,
        })

    topic_of_query : PorticoQuery -> Str
    topic_of_query = |PorticoQuery.(q)| q.topic

    cache_policy_label : CachePolicy -> Str
    cache_policy_label = |policy| match policy {
        None => "none"
        Ttl(secs) => "ttl:${secs.to_str()}"
        PureContentAddressed => "pure-content-addressed"
    }

    query_detail_json : PorticoQuery -> Str
    query_detail_json = |PorticoQuery.(q)|
        "{\"kind\":\"query\",\"topic\":\"${q.topic}\",\"cachePolicy\":\"${cache_policy_label(q.cache_policy)}\",\"payload\":${q.payload_json}}"

    event : Str, Str, Str -> PorticoEvent
    event = |topic, channel, payload_json|
        PorticoEvent.({
            topic: event_topic(topic),
            channel,
            payload_json,
        })

    topic_of_event : PorticoEvent -> Str
    topic_of_event = |PorticoEvent.(e)| e.topic

    channel_of_event : PorticoEvent -> Str
    channel_of_event = |PorticoEvent.(e)| e.channel

    event_detail_json : PorticoEvent -> Str
    event_detail_json = |PorticoEvent.(e)|
        "{\"kind\":\"event\",\"topic\":\"${e.topic}\",\"channel\":\"${e.channel}\",\"payload\":${e.payload_json}}"

    events_for_channel : List(PorticoEvent), Str -> List(PorticoEvent)
    events_for_channel = |events, target_channel|
        events
        |> List.keep_if(|ev| channel_of_event(ev) == target_channel)
}

expect {
    c = PorticoBus.cmd("approve_access", "idem-42", "{\"id\":\"req-1\"}")
    detail = PorticoBus.to_detail_json(c)
    PorticoBus.topic_of_cmd(c) == "portico.cmd.v1.approve_access"
        and PorticoBus.idempotency_key_of(c) == "idem-42"
        and PorticoBus.is_cmd_topic(PorticoBus.topic_of_cmd(c))
        and !PorticoBus.is_event_topic(PorticoBus.topic_of_cmd(c))
        and detail.contains("\"kind\":\"cmd\"")
        and detail.contains("\"idempotencyKey\":\"idem-42\"")
}

expect {
    q = PorticoBus.query("portico.query.v1.search_datasets", Ttl(30), "{\"q\":\"datasets\"}")
    detail = PorticoBus.query_detail_json(q)
    PorticoBus.topic_of_query(q) == "portico.query.v1.search_datasets"
        and PorticoBus.is_query_topic(PorticoBus.topic_of_query(q))
        and !PorticoBus.is_cmd_topic(PorticoBus.topic_of_query(q))
        and detail.contains("\"cachePolicy\":\"ttl:30\"")
}

expect {
    e1 = PorticoBus.event("entity_selected", "channel-a", "{\"entityId\":\"ds-001\"}")
    e2 = PorticoBus.event("entity_selected", "channel-b", "{\"entityId\":\"ds-002\"}")
    detail = PorticoBus.event_detail_json(e1)
    channel_a = PorticoBus.events_for_channel([e1, e2], "channel-a")
    PorticoBus.topic_of_event(e1) == "portico.event.v1.entity_selected"
        and PorticoBus.channel_of_event(e1) == "channel-a"
        and PorticoBus.is_event_topic(PorticoBus.topic_of_event(e1))
        and !PorticoBus.is_query_topic(PorticoBus.topic_of_event(e1))
        and detail.contains("\"channel\":\"channel-a\"")
        and channel_a.len() == 1
}
"#
    .to_owned()
}

/// Renders a Pure Roc 0.1.0 Elm/Elmish Shadow DOM Web Component (`ui/<Module>.roc`) with
/// `import web.{Attr, Html, JsJson, Ui}` (and `web.ArrowBus` when Arrow streaming is enabled),
/// optional `display-mode` zoom handling, HATEOAS capability gating, and passing `expect` tests.
#[allow(clippy::too_many_arguments)]
pub fn render_widget_roc(
    module_name: &str,
    tag: &WidgetTag,
    slice: &SliceId,
    ui: UiFramework,
    mount: MountKind,
    arrow_mode: Option<ArrowMode>,
    zoomable: bool,
) -> String {
    let slice_str = slice.as_str();
    let title = human_title(tag.as_str());
    let btn_class = match ui {
        UiFramework::Wa => "portico-action-btn",
        UiFramework::Daisy => "btn btn-primary btn-sm",
    };

    let arrow_comment = match arrow_mode {
        Some(mode) => format!(
            "# Data-Plane Arrow IPC mode: `{}` (requires `{}`)\n",
            mode.as_str(),
            mode.cedar_action()
        ),
        None => String::new(),
    };

    let arrow_import = if arrow_mode.is_some() {
        "import web.ArrowBus\n"
    } else {
        ""
    };

    let model_arrow_field = if arrow_mode.is_some() {
        "        arrow_mode : Str,\n        arrow_stats : Str,\n"
    } else {
        ""
    };

    let init_arrow_field = match arrow_mode {
        Some(mode) => format!(
            "            arrow_mode: \"{}\",\n            arrow_stats: ArrowBus.stats_json({{}}),\n",
            mode.as_str(),
        ),
        None => String::new(),
    };

    let view_arrow_badge = if arrow_mode.is_some() {
        "                Html.span(\n\
                    [Attr.class(\"portico-pill mono\"), Attr.data(\"arrow-mode\", model.arrow_mode)],\n\
                    [Html.text(\"Arrow IPC: ${model.arrow_mode} · ${model.arrow_stats}\")],\n\
                ),\n"
    } else {
        ""
    };

    let mount_node = match mount {
        MountKind::None => String::new(),
        MountKind::AgGrid => {
            "                Html.mount(\"ag-grid-host\", \"div\", [Ui.attr(\"class\", \"portico-grid-slot\")]),\n"
                .to_owned()
        }
        MountKind::CodeMirror => {
            "                Html.mount(\"cm-editor-host\", \"div\", [Ui.attr(\"class\", \"portico-editor-slot\")]),\n"
                .to_owned()
        }
        MountKind::Canvas => {
            "                Html.mount(\"canvas-host\", \"canvas\", [Ui.attr(\"class\", \"portico-canvas-slot\")]),\n"
                .to_owned()
        }
    };

    let zoom_types_and_helpers = if zoomable {
        "    DisplayMode : [Compact, Maximized]\n\n\
    parse_display_mode : Str -> DisplayMode\n\
    parse_display_mode = |raw| match raw.trim() {\n\
        \"maximized\" => Maximized\n\
        _ => Compact\n\
    }\n\n\
    display_mode_label : DisplayMode -> Str\n\
    display_mode_label = |mode| match mode {\n\
        Compact => \"compact\"\n\
        Maximized => \"maximized\"\n\
    }\n\n"
    } else {
        ""
    };

    let model_zoom_field = if zoomable {
        "        display_mode : DisplayMode,\n"
    } else {
        ""
    };
    let init_zoom_field = if zoomable {
        "            display_mode: attrs |> Ui.get_attr(\"display-mode\") |> parse_display_mode(),\n"
    } else {
        ""
    };
    let update_zoom_arm = if zoomable {
        "        AttrChanged(\"display-mode\", mode) =>\n\
            ({ ..model, display_mode: parse_display_mode(mode) }, [])\n"
    } else {
        ""
    };
    let view_zoom_attr = if zoomable {
        "                Attr.data(\"display-mode\", display_mode_label(model.display_mode)),\n"
    } else {
        ""
    };
    let zoom_expect = if zoomable {
        format!(
            "\nexpect {{\n\
    (m0, _) = {module_name}.init([Ui.attr(\"entity-id\", \"req-1\"), Ui.attr(\"display-mode\", \"compact\")])\n\
    (m1, _) = {module_name}.update(m0, AttrChanged(\"display-mode\", \"maximized\"))\n\
    m0.display_mode == Compact and m1.display_mode == Maximized\n\
}}\n"
        )
    } else {
        String::new()
    };

    let arrow_expect = match arrow_mode {
        Some(mode) => format!(
            "\nexpect {{\n\
    (m0, _) = {module_name}.init([Ui.attr(\"entity-id\", \"req-1\")])\n\
    m0.arrow_mode == \"{}\" and m0.arrow_stats.contains(\"activeConnections\")\n\
}}\n",
            mode.as_str(),
        ),
        None => String::new(),
    };

    format!(
        "# Pure Roc 0.1.0 Elm/Elmish Web Component `<{}>` for slice `{slice_str}`.\n\
# Shadow DOM + shared Portico `adoptedStyleSheets` (`portico-base`). Zero hand-written JS.\n\
{arrow_comment}\n\
{arrow_import}import web.Attr\n\
import web.Html\n\
import web.JsJson\n\
import web.Ui\n\n\
{module_name} :: {{}}.{{\n\
    Cap(a) : [Granted(a), Denied(Str)]\n\n\
{zoom_types_and_helpers}    Model : {{\n\
        entity_id : Str,\n\
        api_base : Str,\n\
        status : Str,\n\
{model_zoom_field}{model_arrow_field}        approve_cap : Cap(Str),\n\
    }}\n\n\
    Msg : [\n\
        AttrChanged(Str, Str),\n\
        ApproveClicked,\n\
        PayloadLoaded(Str),\n\
    ]\n\n\
    non_empty_or : Str, Str -> Str\n\
    non_empty_or = |raw, fallback| {{\n\
        trimmed = raw.trim()\n\
        if trimmed.is_empty() {{ fallback }} else {{ trimmed }}\n\
    }}\n\n\
    init : List(Ui.AttrEntry) -> (Model, List(Ui.Cmd(Msg)))\n\
    init = |attrs| {{\n\
        entity_id = attrs |> Ui.get_attr(\"entity-id\") |> non_empty_or(\"sample-1\")\n\
        api_base = attrs |> Ui.get_attr(\"api-base\") |> non_empty_or(\"/mfe/{slice_str}\")\n\
        model = {{\n\
            entity_id,\n\
            api_base,\n\
            status: \"Pending\",\n\
{init_zoom_field}{init_arrow_field}            approve_cap: Granted(entity_id),\n\
        }}\n\
        (model, [])\n\
    }}\n\n\
    update : Model, Msg -> (Model, List(Ui.Cmd(Msg)))\n\
    update = |model, msg| match msg {{\n\
        AttrChanged(\"entity-id\", id) => ({{ ..model, entity_id: id }}, [])\n\
        AttrChanged(\"api-base\", base) => ({{ ..model, api_base: base }}, [])\n\
{update_zoom_arm}        PayloadLoaded(raw) => match JsJson.parse(raw) {{\n\
            Ok(doc) => {{\n\
                next_status =\n\
                    doc\n\
                    |> JsJson.get_str(\"status\")\n\
                    |> Try.ok_or(model.status)\n\
                ({{ ..model, status: next_status }}, [])\n\
            }}\n\
            Err(_) => (model, [])\n\
        }}\n\
        ApproveClicked => match model.approve_cap {{\n\
            Granted(id) => (\n\
                {{ ..model, status: \"Approved\", approve_cap: Denied(\"Already approved\") }},\n\
                [\n\
                    Ui.dispatch_event(\n\
                        \"portico.cmd.v1.approve_{slice_str}\",\n\
                        \"{{\\\"entity_id\\\":\\\"${{id}}\\\"}}\",\n\
                        True,\n\
                    ),\n\
                ],\n\
            )\n\
            Denied(_) => (model, [])\n\
        }}\n\
        _ => (model, [])\n\
    }}\n\n\
    subscriptions : Model -> List(Ui.Sub)\n\
    subscriptions = |_| [Ui.win_event_sub(\"role\", \"portico.event.v1.role_changed\")]\n\n\
    view : Model -> Html.VNode(Msg)\n\
    view = |model| {{\n\
        action_view = match model.approve_cap {{\n\
            Granted(_) => Html.button(\n\
                [\n\
                    Attr.type_(\"button\"),\n\
                    Attr.class(\"{btn_class}\"),\n\
                    Attr.aria_label(\"Approve {title}\"),\n\
                    Attr.on_click(ApproveClicked),\n\
                ],\n\
                [Html.text(\"Approve\")],\n\
            )\n\
            Denied(reason) => Html.span(\n\
                [Attr.class(\"portico-denied-reason\"), Attr.role(\"status\")],\n\
                [Html.text(reason)],\n\
            )\n\
        }}\n\
        header_view = Html.header(\n\
            [Attr.class(\"portico-card-header\")],\n\
            [\n\
                Html.h3([], [Html.text(\"{title} · ${{model.entity_id}}\")]),\n\
                Html.span(\n\
                    [\n\
                        Attr.class(\"portico-status-pill\"),\n\
                        Attr.role(\"status\"),\n\
                        Attr.attr(\"aria-live\", \"polite\"),\n\
                    ],\n\
                    [Html.text(model.status)],\n\
                ),\n\
{view_arrow_badge}            ],\n\
        )\n\
        body_view = Html.div(\n\
            [Attr.class(\"portico-card-body\")],\n\
            [\n\
                Html.p([], [Html.text(\"Status: ${{model.status}}\")]),\n\
{mount_node}            ],\n\
        )\n\
        Html.section(\n\
            [\n\
                Attr.class(\"portico-card\"),\n\
                Attr.role(\"region\"),\n\
                Attr.aria_label(\"{title}\"),\n\
                Attr.style(\"--portico-widget-surface\", \"var(--surface-raised, #ffffff)\"),\n\
                Attr.data(\"slice\", \"{slice_str}\"),\n\
                Attr.data(\"widget\", \"{}\"),\n\
{view_zoom_attr}            ],\n\
            [\n\
                header_view,\n\
                body_view,\n\
                Html.footer(\n\
                    [\n\
                        Attr.class(\"portico-card-actions\"),\n\
                        Attr.role(\"group\"),\n\
                        Attr.aria_label(\"{title} actions\"),\n\
                    ],\n\
                    [action_view],\n\
                ),\n\
            ],\n\
        )\n\
    }}\n\
}}\n\n\
expect {{\n\
    (m0, _) = {module_name}.init([Ui.attr(\"entity-id\", \"req-42\")])\n\
    (m1, cmds) = {module_name}.update(m0, ApproveClicked)\n\
    (m2, repeat_cmds) = {module_name}.update(m1, ApproveClicked)\n\
    m0.entity_id == \"req-42\"\n\
        and m1.status == \"Approved\"\n\
        and cmds.len() == 1\n\
        and m2.status == \"Approved\"\n\
        and repeat_cmds.len() == 0\n\
}}\n\n\
expect {{\n\
    (m0, _) = {module_name}.init([Ui.attr(\"entity-id\", \"item-1\")])\n\
    (m1, _) = {module_name}.update(m0, PayloadLoaded(\"{{\\\"status\\\":\\\"Active\\\"}}\"))\n\
    (m2, _) = {module_name}.update(m1, AttrChanged(\"entity-id\", \"item-99\"))\n\
    m1.status == \"Active\" and m2.entity_id == \"item-99\"\n\
}}\n{zoom_expect}{arrow_expect}",
        tag.as_str(),
        tag.as_str(),
    )
}

/// Renders an optional `[extern.<Mount>]` block for imperative mount slots.
pub fn render_roc_js_mount_extern(mount: MountKind) -> &'static str {
    match mount {
        MountKind::None | MountKind::Canvas => "",
        MountKind::AgGrid => {
            "\n[extern.AgGrid]\n\
from = \"ag-grid-community\"\n\n\
[extern.AgGrid.symbols]\n\
create_grid = \"createGrid\"\n\
set_grid_option = \"method:setGridOption\"\n\
destroy = \"method:destroy\"\n"
        }
        MountKind::CodeMirror => {
            "\n[extern.CmView]\n\
from = \"@codemirror/view\"\n\n\
[extern.CmView.symbols]\n\
new_view = \"new:EditorView\"\n\
view_dispatch = \"method:dispatch\"\n\
view_destroy = \"method:destroy\"\n"
        }
    }
}

/// Renders a canonical `[component.<tag>]` section for `roc-forge.toml`.
pub fn render_roc_js_component_section(
    widget_module: &str,
    tag: &WidgetTag,
    zoomable: bool,
) -> String {
    let attrs = if zoomable {
        r#"["entity-id", "api-base", "display-mode"]"#
    } else {
        r#"["entity-id", "api-base"]"#
    };
    format!(
        "[component.{tag}]\n\
module = \"{widget_module}\"\n\
class_name = \"{widget_module}Element\"\n\
dom = \"shadow\"\n\
stylesheets = [\"portico-base\"]\n\
mount = \"first-child\"\n\
observed_attributes = {attrs}\n\
properties = [\"entity-id\"]\n",
        tag = tag.as_str(),
    )
}

/// Renders `ui/roc-forge.toml` with Shadow DOM, `stylesheets = ["portico-base"]`,
/// externalized `Portico` runtime imports, and optional mount extern bindings.
pub fn render_roc_js_toml(
    widget_module: &str,
    tag: &WidgetTag,
    zoomable: bool,
    mount: MountKind,
) -> String {
    let mount_externs = render_roc_js_mount_extern(mount);
    let component = render_roc_js_component_section(widget_module, tag, zoomable);

    let arrow_bus_extern = "\n[extern.ArrowBus]\n\
from = \"@portico/arrow-bus\"\n\n\
[extern.ArrowBus.symbols]\n\
subscribe_arrow_json = \"subscribeArrowJson\"\n\
request_arrow_page_json = \"requestArrowPageJson\"\n\
unsubscribe_arrow = \"unsubscribeArrow\"\n\
stats_json = \"arrowBusStatsJson\"\n";

    format!(
        "[emit]\n\
format = \"js+dts\"\n\
int64 = \"number\"\n\
out_dir = \"../static\"\n\
runtime = \"@roc-forge/runtime\"\n\
web_component_runtime = \"@roc-forge/wc\"\n\
{arrow_bus_extern}{mount_externs}\n\
{component}"
    )
}

/// Renders portal-root `roc-forge.toml` targeting `static/gen` so `roc-forge stubs . --portico`
/// and `roc-forge build slices/<slice>/ui/<Module>.roc --config roc-forge.toml --emit=js+dts --out static/gen`
/// compile pure-Roc Shadow DOM Web Components out of the box.
pub fn render_portal_roc_js_toml(
    widget_module: &str,
    tag: &WidgetTag,
    zoomable: bool,
) -> String {
    let component = render_roc_js_component_section(widget_module, tag, zoomable);
    format!(
        "[emit]\n\
format = \"js+dts\"\n\
int64 = \"number\"\n\
out_dir = \"static/gen\"\n\
runtime = \"@roc-forge/runtime\"\n\
web_component_runtime = \"@roc-forge/wc\"\n\n\
[extern.PorticoPortal]\n\
from = \"@portico/shell\"\n\n\
[extern.PorticoPortal.symbols]\n\
post_json = \"postJson\"\n\n\
[extern.ArrowBus]\n\
from = \"@portico/arrow-bus\"\n\n\
[extern.ArrowBus.symbols]\n\
subscribe_arrow_json = \"subscribeArrowJson\"\n\
request_arrow_page_json = \"requestArrowPageJson\"\n\
unsubscribe_arrow = \"unsubscribeArrow\"\n\
stats_json = \"arrowBusStatsJson\"\n\n\
{component}"
    )
}

/// Renders pure Roc 0.1.0 `Service.roc` handlers (zero Rust required).
pub fn render_service_roc(slice: &SliceId, resources: ResourceSet) -> String {
    let ns = slice.as_str();
    let storage_note = format!(
        "postgres={}, valkey={}, kafka={}, qdrant={}",
        resources.postgres, resources.valkey, resources.kafka, resources.qdrant
    );
    format!(
        "# Pure Roc 0.1.0 Vertical Slice Service for `{ns}` ({storage_note}).\n\
# Compiles directly against the prebuilt `portico-kernel` host staticlib.\n\n\
import Domain\n\n\
Service :: {{}}.{{\n\
    CommandResult : [Accepted(Domain.Entity), Rejected(Str)]\n\n\
    handle_approve : Domain.Entity, Str, Domain.SliceGrants -> CommandResult\n\
    handle_approve = |entity, subject_id, grants| {{\n\
        caps = Domain.capabilities_for(entity, subject_id, grants)\n\
        match caps.approve {{\n\
            Granted(cap) => Accepted(Domain.apply_approval(entity, cap))\n\
            Denied(reason) => Rejected(reason)\n\
        }}\n\
    }}\n\
}}\n\n\
expect {{\n\
    entity = {{ id: \"item-1\", title: \"Sample\", requester: \"alice\", status: Pending }}\n\
    grants = {{ can_view: True, can_approve: True, is_agent: False, has_human_approval: False, delegation_id: \"\" }}\n\
    match Service.handle_approve(entity, \"bob\", grants) {{\n\
        Accepted(updated) => updated.status == Approved\n\
        Rejected(_) => False\n\
    }}\n\
}}\n"
    )
}

/// Renders a Rust `service/mod.rs` `CapabilitySlice` stub with `ScopedPg`, `ScopedValkey`, `ScopedKafka`.
pub fn render_service_rust(
    slice: &SliceId,
    transport: ServiceTransport,
    resources: ResourceSet,
) -> String {
    let ns = slice.as_str();
    let pascal = to_pascal_case(ns);
    let schema = slice.postgres_schema();
    let vk_prefix = slice.valkey_prefix();
    let produce_topic = slice.kafka_topic("updated", 1);
    let dlq = slice.kafka_dlq();

    let pg_block = if resources.postgres {
        format!(
            "/// Slice-scoped PostgreSQL handle locked to schema `{schema}`.\n\
pub struct ScopedPg {{\n\
    pub schema: &'static str,\n\
}}\n\n\
impl ScopedPg {{\n\
    pub const fn new() -> Self {{\n\
        Self {{ schema: \"{schema}\" }}\n\
    }}\n\
}}\n\n"
        )
    } else {
        String::new()
    };

    let vk_block = if resources.valkey {
        format!(
            "/// Slice-scoped Valkey handle locked to prefix `{vk_prefix}`.\n\
pub struct ScopedValkey {{\n\
    pub prefix: &'static str,\n\
}}\n\n\
impl ScopedValkey {{\n\
    pub const fn new() -> Self {{\n\
        Self {{ prefix: \"{vk_prefix}\" }}\n\
    }}\n\n\
    pub fn key(&self, suffix: &str) -> String {{\n\
        format!(\"{{}}{{suffix}}\", self.prefix)\n\
    }}\n\
}}\n\n"
        )
    } else {
        String::new()
    };

    let kafka_block = if resources.kafka {
        format!(
            "/// Slice-scoped Kafka producer/consumer handle locked to `portico.{ns}.*` / `{dlq}`.\n\
pub struct ScopedKafka {{\n\
    pub produce_topic: &'static str,\n\
    pub dlq_topic: &'static str,\n\
}}\n\n\
impl ScopedKafka {{\n\
    pub const fn new() -> Self {{\n\
        Self {{\n\
            produce_topic: \"{produce_topic}\",\n\
            dlq_topic: \"{dlq}\",\n\
        }}\n\
    }}\n\
}}\n\n"
        )
    } else {
        String::new()
    };

    format!(
        "//! Rust `CapabilitySlice` service implementation for vertical slice `{ns}`.\n\
//! Upstream transport: `{}`.\n\n\
{pg_block}{vk_block}{kafka_block}/// Vertical slice registration contract mounted at `{}`.\n\
pub struct {pascal}Slice;\n\n\
impl {pascal}Slice {{\n\
    pub const SLICE_ID: &'static str = \"{ns}\";\n\
    pub const MOUNT_PATH: &'static str = \"{}\";\n\
    pub const TRANSPORT: &'static str = \"{}\";\n\
}}\n",
        transport.as_str(),
        slice.mount_path(),
        slice.mount_path(),
        transport.as_str(),
    )
}

/// Renders `migrations/0001_init.sql` strictly scoped to `slice_<id>`.
pub fn render_init_migration_sql(slice: &SliceId, outbox: bool) -> String {
    let schema = slice.postgres_schema();
    let outbox_sql = if outbox {
        format!(
            "\nCREATE TABLE IF NOT EXISTS {schema}.outbox_events (\n\
    event_id      UUID PRIMARY KEY,\n\
    topic         TEXT NOT NULL,\n\
    partition_key TEXT NOT NULL,\n\
    payload_json  JSONB NOT NULL,\n\
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n\
    published_at  TIMESTAMPTZ\n\
);\n"
        )
    } else {
        String::new()
    };

    format!(
        "-- Slice-isolated PostgreSQL 17 schema migration for `{}`.\n\
-- Architectural invariant: NEVER reference any `slice_<other>` schema here.\n\n\
CREATE SCHEMA IF NOT EXISTS {schema};\n\n\
CREATE TABLE IF NOT EXISTS {schema}.items (\n\
    id            TEXT PRIMARY KEY,\n\
    title         TEXT NOT NULL,\n\
    requester     TEXT NOT NULL,\n\
    status        TEXT NOT NULL DEFAULT 'Pending',\n\
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n\
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()\n\
);\n{outbox_sql}",
        slice.as_str(),
    )
}

/// Renders a follow-up slice-scoped SQL migration for `portico g migration`.
pub fn render_named_migration_sql(slice: &SliceId, migration_name: &str) -> String {
    let schema = slice.postgres_schema();
    format!(
        "-- Migration `{migration_name}` strictly scoped to schema `{schema}`.\n\n\
CREATE SCHEMA IF NOT EXISTS {schema};\n\n\
-- Add slice-local DDL below (never reference other `slice_*` schemas):\n\
CREATE TABLE IF NOT EXISTS {schema}.{migration_name} (\n\
    id         TEXT PRIMARY KEY,\n\
    payload    JSONB NOT NULL DEFAULT '{{}}'::jsonb,\n\
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n\
);\n"
    )
}

/// Renders a Protobuf Kafka event contract for a slice.
pub fn render_kafka_proto(slice: &SliceId, event: &str) -> String {
    let ns = slice.as_str();
    let msg = to_pascal_case(event);
    let snake = to_snake_case(event);
    let topic = slice.kafka_topic(&snake, 1);

    format!(
        "syntax = \"proto3\";\n\n\
package portico.{ns}.v1;\n\n\
// Canonical Kafka topic: `{topic}`\n\
message {msg}Event {{\n\
  string event_id = 1;\n\
  string entity_id = 2;\n\
  string actor_id = 3;\n\
  string subject_id = 4;\n\
  string delegation_id = 5;\n\
  int64 occurred_at_unix = 6;\n\
}}\n"
    )
}

/// Renders a typed Kafka producer/consumer stub for `portico g kafka`.
pub fn render_kafka_handler(spec: &GenKafkaSpec) -> String {
    let ns = spec.slice.as_str();
    let snake = to_snake_case(&spec.event);
    let pascal = to_pascal_case(&spec.event);
    let topic = spec.slice.kafka_topic(&snake, 1);
    let dlq = spec.slice.kafka_dlq();

    match spec.direction {
        KafkaDirection::Produce => {
            let delivery = if spec.outbox { "outbox" } else { "direct" };
            format!(
                "//! Kafka producer contract for `{topic}` (delivery = `{delivery}`).\n\n\
pub const PRODUCE_TOPIC: &str = \"{topic}\";\n\
pub const DELIVERY_MODE: &str = \"{delivery}\";\n\n\
pub struct {pascal}Envelope {{\n\
    pub entity_id: String,\n\
    pub actor_id: String,\n\
    pub delegation_id: Option<String>,\n\
}}\n"
            )
        }
        KafkaDirection::Consume => {
            let group_id = format!("portico.cg.{ns}.{snake}");
            let idem = spec.idempotency.as_str();
            format!(
                "//! Kafka consumer contract for `{topic}` (DLQ = `{dlq}`, idempotency = `{idem}`).\n\n\
pub const CONSUME_TOPIC: &str = \"{topic}\";\n\
pub const CONSUMER_GROUP: &str = \"{group_id}\";\n\
pub const DLQ_TOPIC: &str = \"{dlq}\";\n\
pub const IDEMPOTENCY_STORE: &str = \"{idem}\";\n\n\
pub fn on_{snake}(event_id: &str, payload: &[u8]) -> Result<(), String> {{\n\
    if event_id.is_empty() || payload.is_empty() {{\n\
        return Err(\"empty Kafka event\".to_owned());\n\
    }}\n\
    Ok(())\n\
}}\n"
            )
        }
    }
}

/// Renders a `ConnectRPC` or gRPC Protobuf service definition.
pub fn render_rpc_proto(slice: &SliceId, name: &str, protocol: RpcProtocol) -> String {
    let ns = slice.as_str();
    let svc = to_pascal_case(name);
    format!(
        "syntax = \"proto3\";\n\n\
package portico.{ns}.v1;\n\n\
// Protocol: {} (BFF proxies /mfe/{ns}/rpc/* with signed OBO assertions over mTLS)\n\
service {svc}Service {{\n\
  rpc Get{svc} (Get{svc}Request) returns (Get{svc}Response);\n\
}}\n\n\
message Get{svc}Request {{\n\
  string id = 1;\n\
}}\n\n\
message Get{svc}Response {{\n\
  string id = 1;\n\
  string status = 2;\n\
}}\n",
        protocol.as_str(),
    )
}

/// Renders a typed RPC handler stub for `portico g rpc`.
pub fn render_rpc_handler_stub(spec: &GenRpcSpec) -> String {
    let svc = to_pascal_case(&spec.name);
    let ns = spec.slice.as_str();
    format!(
        "//! {} RPC handler stub for slice `{ns}` (`{svc}Service`).\n\
//! Extracts signed `X-Portico-Actor`, `X-Portico-Subject`, and `X-Portico-Delegation` headers.\n\n\
pub const RPC_SERVICE: &str = \"portico.{ns}.v1.{svc}Service\";\n\
pub const RPC_PROTOCOL: &str = \"{}\";\n",
        spec.protocol.as_str(),
        spec.protocol.as_str(),
    )
}

/// Renders a Qdrant hybrid search registration JSON fragment for `portico g search`.
pub fn render_search_spec_json(spec: &GenSearchSpec) -> String {
    let ns = spec.slice.as_str();
    let entity_snake = to_snake_case(&spec.entity);
    let display = human_title(&spec.entity);
    let facets_json: Vec<String> = spec
        .facets
        .iter()
        .map(|f| {
            let label = human_title(f);
            format!(
                "    {{ \"name\": \"{f}\", \"type\": \"keyword\", \"label\": \"{label}\" }}"
            )
        })
        .collect();
    let facets_block = facets_json.join(",\n");
    let kebab = to_kebab_case(ns);

    format!(
        "{{\n\
  \"entityType\": \"{entity_snake}\",\n\
  \"displayName\": \"{display}\",\n\
  \"ingest\": {{\n\
    \"mode\": \"cdc\",\n\
    \"kafkaTopic\": \"portico.search.{ns}.v1\",\n\
    \"snapshotPath\": \"/internal/search/snapshot\"\n\
  }},\n\
  \"fields\": {{\n\
    \"title\": {{ \"source\": \"title\", \"dense\": true, \"sparse\": true, \"boost\": 3.0 }},\n\
    \"body\": {{ \"source\": \"description\", \"dense\": true, \"sparse\": true, \"boost\": 1.0 }}\n\
  }},\n\
  \"facets\": [\n\
{facets_block}\n\
  ],\n\
  \"acl\": {{\n\
    \"cedarAction\": \"Action::View{}\",\n\
    \"principalField\": \"allowed_principals\"\n\
  }},\n\
  \"deepLink\": {{\n\
    \"route\": \"{}\",\n\
    \"widget\": {{ \"mfe\": \"{kebab}-card\", \"attrs\": {{ \"entity-id\": \"{{id}}\" }} }},\n\
    \"drawerSupported\": {}\n\
  }}\n\
}}\n",
        to_pascal_case(ns),
        spec.deep_link.as_str(),
        spec.drawer,
    )
}

/// Renders role JSON + starter Cedar policy for `portico g role`.
pub fn render_role_files(spec: &GenRoleSpec) -> (String, String) {
    let role = spec.role.as_str();
    let accent = spec.visual_accent.as_data_role();
    let parents_json = match &spec.inherits {
        Some(parent) => format!("[\"{}\"]", parent.as_str()),
        None => "[]".to_owned(),
    };
    let json = format!(
        "{{\n\
  \"role\": \"{role}\",\n\
  \"visualAccent\": \"{accent}\",\n\
  \"inherits\": {parents_json}\n\
}}\n"
    );
    let inherit_comment = match &spec.inherits {
        Some(parent) => format!("// Inherits permissions from Role::\"{}\"\n", parent.as_str()),
        None => String::new(),
    };
    let cedar = format!(
        "// Extensible Cedar role policy for Role::\"{role}\" (visual accent: `[data-role=\"{accent}\"]`).\n\
{inherit_comment}@id(\"role-{role}-default-read\")\n\
permit(\n\
    principal in Role::\"{role}\",\n\
    action == Action::\"QueryPaged\",\n\
    resource\n\
);\n"
    );
    (cedar, json)
}

/// Renders `docker-compose.dev.yml` containing ONLY requested services
/// (Postgres 17, Valkey 8, Redpanda, Qdrant).
pub fn render_docker_compose(project_name: &str, resources: ResourceSet) -> String {
    let slug = to_kebab_case(project_name);
    let mut out = format!(
        "# Local Portico dev infrastructure for `{slug}` (generated — only requested resources included).\nservices:\n"
    );

    if resources.postgres {
        out.push_str(
            r#"  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: portico
      POSTGRES_PASSWORD: portico_dev_password
      POSTGRES_DB: portico
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U portico"]
      interval: 5s
      timeout: 3s
      retries: 10
"#,
        );
    }

    if resources.valkey {
        out.push_str(
            r#"  valkey:
    image: valkey/valkey:8-alpine
    ports:
      - "6379:6379"
    command: ["valkey-server", "--appendonly", "yes"]
"#,
        );
    }

    if resources.kafka {
        out.push_str(
            r#"  redpanda:
    image: redpandadata/redpanda:v24.3.1
    command:
      - redpanda
      - start
      - --overprovisioned
      - --smp=1
      - --memory=512M
      - --kafka-addr=PLAINTEXT://0.0.0.0:9092
      - --advertise-kafka-addr=PLAINTEXT://127.0.0.1:9092
    ports:
      - "9092:9092"
"#,
        );
    }

    if resources.qdrant {
        out.push_str(
            r#"  qdrant:
    image: qdrant/qdrant:v1.13.4
    ports:
      - "6333:6333"
      - "6334:6334"
"#,
        );
    }

    out
}

/// Renders a multi-stage `Dockerfile`.
pub fn render_dockerfile(name: &str, lang: SliceImpl) -> String {
    let bin = to_kebab_case(name);
    match lang {
        SliceImpl::Roc => format!(
            "# Pure Roc 0.1.0 vertical-slice container for `{bin}`\n\
# Tip: run `roc-forge stubs . --portico` before native `roc check` / `roc test` in CI.\n\
FROM debian:bookworm-slim AS runtime\n\
WORKDIR /app\n\
COPY main.roc portico-slice.json ./\n\
COPY policies ./policies\n\
COPY Domain.roc Service.roc ./\n\
EXPOSE 8080\n\
CMD [\"/app/{bin}\"]\n"
        ),
        SliceImpl::Rust => format!(
            "# Rust vertical-slice container for `{bin}`\n\
FROM rust:1.85-slim AS builder\n\
WORKDIR /src\n\
COPY . .\n\
RUN cargo build --release\n\n\
FROM debian:bookworm-slim AS runtime\n\
WORKDIR /app\n\
COPY --from=builder /src/target/release/{bin} /usr/local/bin/{bin}\n\
EXPOSE 8080\n\
CMD [\"/usr/local/bin/{bin}\"]\n"
        ),
        SliceImpl::Python => format!(
            "# Python vertical-slice HTML-fragment service for `{bin}`\n\
FROM python:3.12-slim AS runtime\n\
WORKDIR /app\n\
COPY portico-slice.json ./\n\
COPY policies ./policies\n\
COPY service ./service\n\
EXPOSE 8080\n\
CMD [\"python3\", \"service/server.py\"]\n"
        ),
        SliceImpl::Node => format!(
            "# Node.js native TypeScript vertical-slice HTML-fragment service for `{bin}`\n\
FROM node:24-slim AS runtime\n\
WORKDIR /app\n\
COPY portico-slice.json ./\n\
COPY policies ./policies\n\
COPY service ./service\n\
EXPOSE 8080\n\
CMD [\"node\", \"service/server.ts\"]\n"
        ),
    }
}

/// Renders `mise.toml` for zero-Vite local `Portico` squad DX.
pub fn render_mise_toml(
    name: &str,
    ui: UiFramework,
    lang: SliceImpl,
    resources: ResourceSet,
) -> String {
    let compose_task = if resources.is_empty() {
        String::new()
    } else {
        "\n[tasks.infra]\n\
description = \"Start local dev dependencies (only requested resources)\"\n\
run = \"docker compose -f docker-compose.dev.yml up -d\"\n"
            .to_owned()
    };

    let test_cmd = match lang {
        SliceImpl::Roc => "roc test Domain.roc && portico verify .",
        SliceImpl::Rust => "cargo test && portico verify .",
        SliceImpl::Python => "python3 -m unittest discover -s service && portico verify .",
        SliceImpl::Node => "node --test service/*.test.* && portico verify .",
    };

    format!(
        "# Zero-Vite Portico squad DX configuration for `{name}` (UI: {}).\n\
[tools]\n\
\"github:roc-lang/roc\" = \"0.1.0\"\n\
pnpm = \"latest\"\n\
{compose_task}\n\
[tasks.sync-roc-stubs]\n\
description = \"Generate native Roc 0.1.0 stdlib package under target/roc-forge/std/ (for roc check, roc test, and Roc LSP)\"\n\
run = \"roc-forge stubs . --portico\"\n\n\
[tasks.build-roc-ssr]\n\
description = \"Transpile pure-Roc Html DSL views (*Views.roc) into native Rust SSR modules (roc-forge --emit=rs)\"\n\
depends = [\"sync-roc-stubs\"]\n\
run = \"find . -name '*Views.roc' -not -path './target/*' -exec roc-forge build {{}} --emit=rs --out src/generated \\\\;\"\n\n\
[tasks.verify]\n\
description = \"Run Portico architectural fitness gate and unit tests\"\n\
depends = [\"sync-roc-stubs\"]\n\
run = \"{test_cmd}\"\n\n\
[tasks.dev]\n\
description = \"Run local Portico dev harness with CSS HMR\"\n\
depends = [\"sync-roc-stubs\"]\n\
run = \"echo 'Starting Portico dev loop for {name} (ui={})...'\"\n",
        ui.as_str(),
        ui.as_str(),
    )
}

/// Renders canonical Topology 2.5 `portal-importmap.json` with optional `scoped-wc` scopes.
pub fn render_importmap(scopes: &[(String, BTreeMap<String, String>)]) -> String {
    let mut out = String::from(
        r#"{
  "imports": {
    "@roc-forge/runtime": "/static/shared/roc-runtime.js",
    "@roc-forge/wc": "/static/shared/roc-web-component.js",
    "@portico/arrow-bus": "/static/shared/portico-arrow-bus.js",
    "@portico/bus-replay": "/static/shared/portico-bus-replay.js",
    "@portico/hypermedia": "/static/shared/portico-hypermedia.js",
    "@portico/render-slot": "/static/shared/portico-render-slot.js",
    "@portico/slot-resilience": "/static/shared/portico-slot-resilience.js",
    "@portico/telemetry": "/static/shared/portico-telemetry.js",
    "@portico/offline-queue": "/static/shared/portico-offline-queue.js",
    "@portico/split-pane": "/static/shared/portico-split-pane.js",
    "@portico/i18n": "/static/shared/portico-i18n.js",
    "@portico/shell": "/static/shared/portico-portal-shell.js",
    "ag-grid-community": "/shared/ag-grid.v33.js",
    "@awesome.me/webawesome/": "/shared/wa/v3/"
  }"#,
    );

    if !scopes.is_empty() {
        out.push_str(",\n  \"scopes\": {\n");
        for (idx, (scope_path, mappings)) in scopes.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str(&format!("    \"{scope_path}\": {{\n"));
            for (m_idx, (k, v)) in mappings.iter().enumerate() {
                if m_idx > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&format!("      \"{k}\": \"{v}\""));
            }
            out.push_str("\n    }");
        }
        out.push_str("\n  }");
    }

    out.push_str("\n}\n");
    out
}

/// Converts an arbitrary Kafka topic or slice name into a Kubernetes RFC-1123
/// subdomain-compliant `metadata.name` (lowercase alphanumeric, `-`, and `.`).
pub fn dns1123_k8s_name(raw: &str) -> String {
    let normalized: String = raw
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '-' | '.' => c,
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '-',
        })
        .collect();
    normalized.trim_matches(['-', '.']).to_owned()
}

/// Renders Kubernetes Deployment & Service YAML.
pub fn render_k8s_deployment(name: &str, slice_id: &SliceId) -> String {
    let app = to_kebab_case(name);
    let ns = slice_id.as_str();
    format!(
        r"apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app}
  labels:
    app.kubernetes.io/name: {app}
    portico.io/slice: {ns}
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: {app}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: {app}
        portico.io/slice: {ns}
    spec:
      containers:
        - name: {app}
          image: ghcr.io/portico/{app}:0.1.0
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: {app}-svc
spec:
  selector:
    app.kubernetes.io/name: {app}
  ports:
    - port: 8080
      targetPort: 8080
"
    )
}

/// Renders a zero-trust Kubernetes `NetworkPolicy` for a slice.
pub fn render_k8s_network_policy(slice_id: &SliceId, resources: ResourceSet) -> String {
    let ns = slice_id.as_str();
    let app = to_kebab_case(ns);
    let mut egress_rules = String::new();
    if resources.postgres {
        egress_rules.push_str("    - ports:\n        - protocol: TCP\n          port: 5432\n");
    }
    if resources.valkey {
        egress_rules.push_str("    - ports:\n        - protocol: TCP\n          port: 6379\n");
    }
    if resources.kafka {
        egress_rules.push_str("    - ports:\n        - protocol: TCP\n          port: 9092\n");
    }
    if resources.qdrant {
        egress_rules.push_str("    - ports:\n        - protocol: TCP\n          port: 6333\n");
    }
    let egress_block = if egress_rules.is_empty() {
        "  egress: []\n".to_owned()
    } else {
        format!("  egress:\n{egress_rules}")
    };

    format!(
        r"apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: portico-{app}-isolation
spec:
  podSelector:
    matchLabels:
      portico.io/slice: {ns}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              portico.io/role: portal-bff
      ports:
        - protocol: TCP
          port: 8080
{egress_block}"
    )
}

/// Renders STRICT mTLS `PeerAuthentication` and `AuthorizationPolicy`.
pub fn render_k8s_mtls_policy(name: &str, slice_id: &SliceId) -> String {
    let app = to_kebab_case(name);
    let ns = slice_id.as_str();
    format!(
        r#"apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: {app}-strict-mtls
spec:
  selector:
    matchLabels:
      portico.io/slice: {ns}
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: {app}-bff-only
spec:
  selector:
    matchLabels:
      portico.io/slice: {ns}
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/portico/sa/portal-bff"]
"#
    )
}

/// Renders a Strimzi `KafkaBridge` (`kafka.strimzi.io/v1`) so the portal's
/// `RedpandaKafkaBroker` (`REDPANDA_HTTP_URL`) can publish over HTTP on Strimzi clusters.
pub fn render_strimzi_kafka_bridge() -> String {
    r"apiVersion: kafka.strimzi.io/v1
kind: KafkaBridge
metadata:
  name: portico-bridge
  labels:
    strimzi.io/cluster: portico-kafka
    app.kubernetes.io/part-of: portico-portal
spec:
  replicas: 1
  bootstrapServers: portico-kafka-kafka-bootstrap:9092
  http:
    port: 8080
  resources:
    requests:
      cpu: 50m
      memory: 256Mi
    limits:
      memory: 384Mi
"
    .to_owned()
}

/// Renders Strimzi `KafkaTopic` & `KafkaUser` (`kafka.strimzi.io/v1`) CRDs for one slice.
pub fn render_strimzi_resources_for_slice(slice_id: &SliceId) -> String {
    let ns = slice_id.as_str();
    let topic = slice_id.kafka_topic("updated", 1);
    let topic_meta = dns1123_k8s_name(&topic);
    let dlq = slice_id.kafka_dlq();
    let dlq_meta = dns1123_k8s_name(&dlq);
    let user = format!("portico-slice-{}", to_kebab_case(ns));
    format!(
        r"apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata:
  name: {topic_meta}
  labels:
    strimzi.io/cluster: portico-kafka
spec:
  topicName: {topic}
  partitions: 3
  replicas: 1
---
apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata:
  name: {dlq_meta}
  labels:
    strimzi.io/cluster: portico-kafka
spec:
  topicName: {dlq}
  partitions: 3
  replicas: 1
---
apiVersion: kafka.strimzi.io/v1
kind: KafkaUser
metadata:
  name: {user}
  labels:
    strimzi.io/cluster: portico-kafka
spec:
  authentication:
    type: tls
  authorization:
    type: simple
    acls:
      - resource:
          type: topic
          name: portico.{ns}.
          patternType: prefix
        operations: [Write, Describe]
      - resource:
          type: topic
          name: {dlq}
          patternType: literal
        operations: [Write, Read, Describe]
"
    )
}

/// Renders OpenTelemetry `ServiceMonitor`.
pub fn render_otel_monitor(name: &str, slice_id: &SliceId) -> String {
    let app = to_kebab_case(name);
    let ns = slice_id.as_str();
    format!(
        r"apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: {app}-otel
spec:
  selector:
    matchLabels:
      portico.io/slice: {ns}
  endpoints:
    - port: http
      path: /metrics
      interval: 15s
"
    )
}

/// Renders KEDA `ScaledObject`.
pub fn render_keda_scaled_object(name: &str, slice_id: &SliceId) -> String {
    let app = to_kebab_case(name);
    let ns = slice_id.as_str();
    format!(
        r#"apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata:
  name: {app}-scaler
spec:
  scaleTargetRef:
    name: {app}
  minReplicaCount: 2
  maxReplicaCount: 12
  triggers:
    - type: kafka
      metadata:
        bootstrapServers: portico-kafka-bootstrap:9092
        consumerGroup: portico.cg.{ns}.sync
        topic: portico.{ns}.updated.v1
        lagThreshold: "50"
"#
    )
}

/// Renders `k8s/kustomization.yaml` for a scaffolded slice's base Kubernetes resources.
pub fn render_k8s_base_kustomization(deploy: DeploySet) -> String {
    let mut resources = vec!["deployment.yaml", "network-policy.yaml"];
    if deploy.mtls {
        resources.push("mtls-policy.yaml");
    }
    if deploy.otel {
        resources.push("otel-monitor.yaml");
    }
    if deploy.keda {
        resources.push("keda-scaledobject.yaml");
    }
    let items = resources
        .into_iter()
        .map(|r| format!("  - {r}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r"apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
{items}
"
    )
}

/// Renders `strimzi/kustomization.yaml` for a scaffolded slice's Strimzi CRDs.
pub fn render_strimzi_base_kustomization() -> String {
    r"apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - kafka-resources.yaml
"
    .to_owned()
}

/// Renders a Kustomize `kustomization.yaml` referencing valid base directories
/// (compliant with Kustomize's default `LoadRestrictionsRootOnly`).
pub fn render_kustomization(deploy: DeploySet) -> String {
    let mut resources = vec!["../k8s"];
    if deploy.strimzi {
        resources.push("../strimzi");
    }
    let items = resources
        .into_iter()
        .map(|r| format!("  - {r}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r"apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
{items}
"
    )
}

/// Renders Helm `Chart.yaml`.
pub fn render_helm_chart(name: &str) -> String {
    let chart = to_kebab_case(name);
    format!(
        r#"apiVersion: v2
name: {chart}
description: Portico vertical slice Helm chart
type: application
version: 0.1.0
appVersion: "0.1.0"
"#
    )
}

/// Renders Helm `values.yaml`.
pub fn render_helm_values(name: &str, slice_id: &SliceId, deploy: DeploySet) -> String {
    let app = to_kebab_case(name);
    let slice = slice_id.as_str();
    let mtls = deploy.mtls;
    let otel = deploy.otel;
    let keda = deploy.keda;
    let strimzi = deploy.strimzi;
    format!(
        r#"replicaCount: 2
sliceId: {slice}
image:
  repository: ghcr.io/portico/{app}
  tag: "0.1.0"
features:
  mtls: {mtls}
  otel: {otel}
  keda: {keda}
  strimzi: {strimzi}
"#
    )
}

// ---------------------------------------------------------------------------
// `portico sync` Production Ops Templates (Kustomize, Helm, Grafana)
// ---------------------------------------------------------------------------

/// Projected remote-slice deployment metadata derived from a `CapabilityManifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSliceDeploySpec {
    /// Canonical `snake_case` slice identifier.
    pub slice_id: String,
    /// DNS-safe `kebab-case` identifier for Kubernetes resources.
    pub kebab_id: String,
    /// Upstream BFF transport protocol.
    pub transport: ServiceTransport,
    /// Slice backend runtime implementation.
    pub implementation: SliceImpl,
    /// Effective upstream URI for BFF reverse-proxying.
    pub upstream: String,
    /// Container and Service TCP port.
    pub port: u16,
    /// HTTP health probe path.
    pub health_path: String,
    /// Portal mount path (`/mfe/<slice_id>`).
    pub mount_path: String,
    /// Backing infrastructure resources required by this slice.
    pub resources: ResourceSet,
}

impl RemoteSliceDeploySpec {
    /// Projects a [`CapabilityManifest`] into a [`RemoteSliceDeploySpec`] when the slice
    /// runs out-of-process (`service.transport != in-process` or `service.upstream.is_some()`).
    pub fn from_manifest(manifest: &CapabilityManifest, resources: ResourceSet) -> Option<Self> {
        let is_remote = manifest.service.transport != ServiceTransport::InProcess
            || manifest.service.upstream.is_some();
        if !is_remote {
            return None;
        }
        let slice_id = manifest.id.as_str().to_owned();
        let kebab_id = to_kebab_case(&slice_id);
        let upstream = manifest
            .service
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("http://{kebab_id}-svc.internal:8080"),
                str::to_owned,
            );
        let port = extract_upstream_port(&upstream);
        let health_path = if manifest.service.health_path.trim().is_empty() {
            "/healthz".to_owned()
        } else {
            manifest.service.health_path.clone()
        };
        Some(Self {
            slice_id,
            kebab_id,
            transport: manifest.service.transport,
            implementation: manifest.implementation,
            upstream,
            port,
            health_path,
            mount_path: manifest.service.mount_path.clone(),
            resources,
        })
    }

    /// Relative filename inside `deploy/kustomize/` for this remote slice.
    pub fn kustomize_filename(&self) -> String {
        format!("slice-{}.yaml", self.kebab_id)
    }
}

/// Projected per-slice network isolation metadata for Helm `values.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceNetpolSpec {
    /// Canonical `snake_case` slice identifier.
    pub slice_id: String,
    /// DNS-safe `kebab-case` identifier.
    pub kebab_id: String,
    /// Slice service ingress port.
    pub port: u16,
    /// Backing infrastructure resources permitted for egress.
    pub resources: ResourceSet,
}

impl SliceNetpolSpec {
    /// Builds a [`SliceNetpolSpec`] from a discovered [`CapabilityManifest`].
    pub fn from_manifest(manifest: &CapabilityManifest, resources: ResourceSet) -> Self {
        let slice_id = manifest.id.as_str().to_owned();
        let kebab_id = to_kebab_case(&slice_id);
        let port = manifest
            .service
            .upstream
            .as_deref()
            .map_or(8080, extract_upstream_port);
        Self {
            slice_id,
            kebab_id,
            port,
            resources,
        }
    }
}

/// Extracts the TCP port from an upstream URL (defaulting to `8080`).
fn extract_upstream_port(upstream: &str) -> u16 {
    let trimmed = upstream.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let port_str = authority
        .strip_prefix('[')
        .map_or_else(
            || authority.rsplit_once(':').map(|(_, p)| p),
            |rest| rest.split_once("]:").map(|(_, p)| p),
        );
    port_str
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8080)
}

/// Builds the canonical portal runtime environment variables read by
/// `BackendBundle::from_env()` and `PortalRegistry::load_from_dir()`.
fn portal_backend_env_entries(
    resources: ResourceSet,
    remote_slices: &[RemoteSliceDeploySpec],
) -> Vec<(String, String)> {
    let mut entries = vec![
        ("HOST".to_owned(), "0.0.0.0".to_owned()),
        ("PORT".to_owned(), "3040".to_owned()),
        ("PORTICO_PORTAL_BASE_DIR".to_owned(), "/app".to_owned()),
        ("PORTICO_REQUIRE_JWT".to_owned(), "true".to_owned()),
        ("PORTICO_STRICT_BACKENDS".to_owned(), "false".to_owned()),
    ];
    if resources.postgres {
        entries.push((
            "DATABASE_URL".to_owned(),
            "postgres://portico_kernel:CHANGE_ME_DEV@portico-pg-rw:5432/portico_portal".to_owned(),
        ));
    }
    if resources.valkey {
        entries.push((
            "VALKEY_URL".to_owned(),
            "redis://portico_kernel:CHANGE_ME_DEV@portico-valkey:6379".to_owned(),
        ));
    }
    if resources.qdrant {
        entries.push(("QDRANT_URL".to_owned(), "http://portico-qdrant:6333".to_owned()));
    }
    if resources.kafka {
        entries.push((
            "REDPANDA_HTTP_URL".to_owned(),
            "http://portico-bridge-bridge-service:8080".to_owned(),
        ));
    }
    for slice in remote_slices {
        entries.push((
            format!("PORTICO_UPSTREAM_{}", slice.slice_id.to_ascii_uppercase()),
            format!("http://{}-svc:{}", slice.kebab_id, slice.port),
        ));
    }
    if !remote_slices.is_empty() {
        entries.push((
            "PORTICO_REMOTE_SLICE_COUNT".to_owned(),
            remote_slices.len().to_string(),
        ));
    }
    entries
}

/// Renders `deploy/k8s/kustomization.yaml` so `deploy/kustomize/kustomization.yaml` can
/// reference `../k8s` under Kustomize's default `LoadRestrictionsRootOnly` security policy.
pub fn render_sync_k8s_base_kustomization() -> String {
    r"# Auto-generated by `portico sync` — base Kustomization for zero-trust slice NetworkPolicies.
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - network-policy.yaml
"
    .to_owned()
}

/// Renders `deploy/kustomize/kustomization.yaml` referencing derived network policies,
/// portal manifests, and any discovered remote slice deployment/service manifests.
pub fn render_sync_kustomization(remote_slices: &[RemoteSliceDeploySpec]) -> String {
    let mut resources: Vec<String> = vec![
        "../k8s".to_owned(),
        "portal-deployment.yaml".to_owned(),
        "portal-service.yaml".to_owned(),
    ];
    resources.extend(remote_slices.iter().map(RemoteSliceDeploySpec::kustomize_filename));

    let items = resources
        .into_iter()
        .map(|entry| format!("  - {entry}"))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r"# Auto-generated by `portico sync` — deterministic production Kustomize overlay.
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: portico-portal
labels:
  - pairs:
      app.kubernetes.io/part-of: portico-portal
      app.kubernetes.io/managed-by: portico-sync
resources:
{items}
"
    )
}

/// Renders production-hardened `deploy/kustomize/portal-deployment.yaml` with non-root
/// security context, `/healthz` probes (including `startupProbe` for cold seeding),
/// `BackendBundle::from_env()` wiring, and Prometheus scrape annotations.
pub fn render_sync_portal_deployment(
    resources: ResourceSet,
    remote_slices: &[RemoteSliceDeploySpec],
) -> String {
    let env_yaml = portal_backend_env_entries(resources, remote_slices)
        .into_iter()
        .map(|(k, v)| format!("            - name: {k}\n              value: \"{v}\""))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"# Auto-generated by `portico sync` — production-hardened Topology 2.5 Portal Deployment.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: portico-portal
  labels:
    app.kubernetes.io/name: portico-portal
    app.kubernetes.io/component: portal-bff
    portico.io/role: portal-bff
    portico.metrics/scrape: \"true\"
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: portico-portal
      portico.io/role: portal-bff
  template:
    metadata:
      labels:
        app.kubernetes.io/name: portico-portal
        app.kubernetes.io/component: portal-bff
        portico.io/role: portal-bff
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "3040"
        prometheus.io/path: "/metrics"
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: portico-portal
          image: ghcr.io/portico/portico-portal:2.5.0
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: 3040
              protocol: TCP
          env:
{env_yaml}
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop:
                - ALL
          startupProbe:
            httpGet:
              path: /healthz
              port: http
            periodSeconds: 5
            timeoutSeconds: 3
            failureThreshold: 30
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 5
            periodSeconds: 10
            timeoutSeconds: 3
            failureThreshold: 3
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 15
            periodSeconds: 20
            timeoutSeconds: 3
            failureThreshold: 3
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 512Mi
          volumeMounts:
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir: {{}}
"#
    )
}

/// Renders `deploy/kustomize/portal-service.yaml` with Prometheus scrape annotations.
pub fn render_sync_portal_service() -> String {
    "\
# Auto-generated by `portico sync` — Portal BFF ClusterIP Service.
apiVersion: v1
kind: Service
metadata:
  name: portico-portal
  labels:
    app.kubernetes.io/name: portico-portal
    app.kubernetes.io/component: portal-bff
    portico.io/role: portal-bff
    portico.metrics/scrape: \"true\"
  annotations:
    prometheus.io/scrape: \"true\"
    prometheus.io/port: \"3040\"
    prometheus.io/path: \"/metrics\"
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: portico-portal
    portico.io/role: portal-bff
  ports:
    - name: http
      port: 3040
      targetPort: http
      protocol: TCP
"
    .to_owned()
}

/// Renders `deploy/kustomize/slice-<kebab-id>.yaml` (`Deployment` + `Service`) for a remote slice.
pub fn render_sync_remote_slice_manifest(slice: &RemoteSliceDeploySpec) -> String {
    let app = format!("portico-slice-{}", slice.kebab_id);
    let svc_name = format!("{}-svc", slice.kebab_id);
    let ns = &slice.slice_id;
    let transport = slice.transport.as_str();
    let runtime_impl = slice.implementation.as_str();
    let port = slice.port;
    let health_path = &slice.health_path;

    format!(
        r#"# Auto-generated by `portico sync` — remote vertical slice `{ns}` ({transport}, {runtime_impl}).
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app}
  labels:
    app.kubernetes.io/name: {app}
    app.kubernetes.io/component: vertical-slice
    portico.io/slice: {ns}
    portico.io/transport: {transport}
    portico.io/implementation: {runtime_impl}
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: {app}
      portico.io/slice: {ns}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: {app}
        app.kubernetes.io/component: vertical-slice
        portico.io/slice: {ns}
        portico.io/transport: {transport}
        portico.io/implementation: {runtime_impl}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: {app}
          image: ghcr.io/portico/{app}:0.1.0
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: {port}
              protocol: TCP
          env:
            - name: PORT
              value: "{port}"
            - name: PORTICO_SLICE_ID
              value: "{ns}"
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop:
                - ALL
          readinessProbe:
            httpGet:
              path: {health_path}
              port: http
            initialDelaySeconds: 5
            periodSeconds: 10
            timeoutSeconds: 3
          livenessProbe:
            httpGet:
              path: {health_path}
              port: http
            initialDelaySeconds: 15
            periodSeconds: 20
            timeoutSeconds: 3
          resources:
            requests:
              cpu: 50m
              memory: 64Mi
            limits:
              cpu: 250m
              memory: 256Mi
          volumeMounts:
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir: {{}}
---
apiVersion: v1
kind: Service
metadata:
  name: {svc_name}
  labels:
    app.kubernetes.io/name: {app}
    portico.io/slice: {ns}
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: {app}
    portico.io/slice: {ns}
  ports:
    - name: http
      port: {port}
      targetPort: http
      protocol: TCP
"#
    )
}

/// Renders `deploy/helm/portico-portal/Chart.yaml`.
pub fn render_sync_helm_chart() -> String {
    r#"# Auto-generated by `portico sync`.
apiVersion: v2
name: portico-portal
description: Production Topology 2.5 Portico Portal BFF and vertical slices Helm chart
type: application
version: 0.1.0
appVersion: "2.5.0"
"#
    .to_owned()
}

/// Renders `deploy/helm/portico-portal/values.yaml` derived from discovered manifests.
pub fn render_sync_helm_values(
    resources: ResourceSet,
    all_slices: &[SliceNetpolSpec],
    remote_slices: &[RemoteSliceDeploySpec],
) -> String {
    let env_yaml = portal_backend_env_entries(resources, remote_slices)
        .into_iter()
        .map(|(k, v)| format!("  {k}: \"{v}\""))
        .collect::<Vec<_>>()
        .join("\n");

    let remote_slices_yaml = if remote_slices.is_empty() {
        "remoteSlices: []\n".to_owned()
    } else {
        let entries = remote_slices
            .iter()
            .map(|slice| {
                format!(
                    r#"  - id: {id}
    name: portico-slice-{kebab}
    serviceName: {kebab}-svc
    transport: {transport}
    implementation: {runtime_impl}
    upstream: "{upstream}"
    mountPath: "{mount_path}"
    healthPath: "{health_path}"
    port: {port}
    replicaCount: 2
    image:
      repository: ghcr.io/portico/portico-slice-{kebab}
      tag: "0.1.0""#,
                    id = slice.slice_id,
                    kebab = slice.kebab_id,
                    transport = slice.transport.as_str(),
                    runtime_impl = slice.implementation.as_str(),
                    upstream = slice.upstream,
                    mount_path = slice.mount_path,
                    health_path = slice.health_path,
                    port = slice.port,
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!("remoteSlices:\n{entries}\n")
    };

    let netpol_slices_yaml = if all_slices.is_empty() {
        "  slices: []\n".to_owned()
    } else {
        let entries = all_slices
            .iter()
            .map(|slice| {
                let mut egress_ports = Vec::new();
                if slice.resources.postgres {
                    egress_ports.push(5432u16);
                }
                if slice.resources.valkey {
                    egress_ports.push(6379u16);
                }
                if slice.resources.kafka {
                    egress_ports.push(9092u16);
                }
                if slice.resources.qdrant {
                    egress_ports.push(6333u16);
                }
                let egress_block = if egress_ports.is_empty() {
                    "      egressPorts: []".to_owned()
                } else {
                    let list = egress_ports
                        .into_iter()
                        .map(|p| format!("        - {p}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    format!("      egressPorts:\n{list}")
                };
                format!(
                    "    - id: {}\n      kebab: {}\n      port: {}\n{egress_block}",
                    slice.slice_id, slice.kebab_id, slice.port,
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!("  slices:\n{entries}\n")
    };

    format!(
        r#"# Auto-generated by `portico sync` — Topology 2.5 Portico Portal Helm values.
replicaCount: 2
image:
  repository: ghcr.io/portico/portico-portal
  tag: "2.5.0"
  pullPolicy: IfNotPresent
service:
  type: ClusterIP
  port: 3040
resources:
  requests:
    cpu: 100m
    memory: 128Mi
  limits:
    cpu: 500m
    memory: 512Mi
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
env:
{env_yaml}
metrics:
  enabled: true
  port: 3040
  path: "/metrics"
  interval: "15s"
networkPolicies:
  enabled: true
{netpol_slices_yaml}{remote_slices_yaml}"#
    )
}

/// Renders `deploy/helm/portico-portal/templates/deployment.yaml` using Helm Go templates.
pub fn render_sync_helm_deployment_template() -> String {
    r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-portal
  labels:
    app.kubernetes.io/name: portico-portal
    app.kubernetes.io/instance: {{ .Release.Name }}
    app.kubernetes.io/component: portal-bff
    portico.io/role: portal-bff
    portico.metrics/scrape: "true"
spec:
  replicas: {{ .Values.replicaCount }}
  selector:
    matchLabels:
      app.kubernetes.io/name: portico-portal
      app.kubernetes.io/instance: {{ .Release.Name }}
      portico.io/role: portal-bff
  template:
    metadata:
      labels:
        app.kubernetes.io/name: portico-portal
        app.kubernetes.io/instance: {{ .Release.Name }}
        app.kubernetes.io/component: portal-bff
        portico.io/role: portal-bff
      {{- if .Values.metrics.enabled }}
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: {{ .Values.metrics.port | quote }}
        prometheus.io/path: {{ .Values.metrics.path | quote }}
      {{- end }}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: {{ .Values.securityContext.runAsNonRoot }}
        runAsUser: {{ .Values.securityContext.runAsUser }}
        runAsGroup: {{ .Values.securityContext.runAsGroup }}
        fsGroup: {{ .Values.securityContext.runAsGroup }}
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: portico-portal
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          imagePullPolicy: {{ .Values.image.pullPolicy }}
          ports:
            - name: http
              containerPort: {{ .Values.service.port }}
              protocol: TCP
          env:
            {{- range $key, $val := .Values.env }}
            - name: {{ $key }}
              value: {{ $val | quote }}
            {{- end }}
          securityContext:
            runAsNonRoot: {{ .Values.securityContext.runAsNonRoot }}
            readOnlyRootFilesystem: {{ .Values.securityContext.readOnlyRootFilesystem }}
            allowPrivilegeEscalation: {{ .Values.securityContext.allowPrivilegeEscalation }}
            capabilities:
              drop:
                - ALL
          startupProbe:
            httpGet:
              path: /healthz
              port: http
            periodSeconds: 5
            timeoutSeconds: 3
            failureThreshold: 30
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 5
            periodSeconds: 10
            timeoutSeconds: 3
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 15
            periodSeconds: 20
            timeoutSeconds: 3
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          volumeMounts:
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir: {}
"#
    .to_owned()
}

/// Renders `deploy/helm/portico-portal/templates/service.yaml` using Helm Go templates.
pub fn render_sync_helm_service_template() -> String {
    r#"apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}-portal
  labels:
    app.kubernetes.io/name: portico-portal
    app.kubernetes.io/instance: {{ .Release.Name }}
    app.kubernetes.io/component: portal-bff
    portico.io/role: portal-bff
    portico.metrics/scrape: "true"
  {{- if .Values.metrics.enabled }}
  annotations:
    prometheus.io/scrape: "true"
    prometheus.io/port: {{ .Values.metrics.port | quote }}
    prometheus.io/path: {{ .Values.metrics.path | quote }}
  {{- end }}
spec:
  type: {{ .Values.service.type }}
  selector:
    app.kubernetes.io/name: portico-portal
    app.kubernetes.io/instance: {{ .Release.Name }}
    portico.io/role: portal-bff
  ports:
    - name: http
      port: {{ .Values.service.port }}
      targetPort: http
      protocol: TCP
"#
    .to_owned()
}

/// Renders `deploy/helm/portico-portal/templates/networkpolicies.yaml` using Helm Go templates.
pub fn render_sync_helm_networkpolicies_template() -> String {
    r"{{- if .Values.networkPolicies.enabled }}
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ .Release.Name }}-portal-bff
  labels:
    app.kubernetes.io/name: portico-portal
    app.kubernetes.io/instance: {{ .Release.Name }}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: portico-portal
      app.kubernetes.io/instance: {{ .Release.Name }}
      portico.io/role: portal-bff
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - ports:
        - protocol: TCP
          port: {{ .Values.service.port }}
  egress:
    - ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    {{- range .Values.remoteSlices }}
    - to:
        - podSelector:
            matchLabels:
              portico.io/slice: {{ .id }}
      ports:
        - protocol: TCP
          port: {{ .port }}
    {{- end }}
{{- range .Values.networkPolicies.slices }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ $.Release.Name }}-slice-{{ .kebab }}-isolation
  labels:
    app.kubernetes.io/instance: {{ $.Release.Name }}
    portico.io/slice: {{ .id }}
spec:
  podSelector:
    matchLabels:
      portico.io/slice: {{ .id }}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              portico.io/role: portal-bff
      ports:
        - protocol: TCP
          port: {{ .port }}
  {{- if .egressPorts }}
  egress:
    {{- range .egressPorts }}
    - ports:
        - protocol: TCP
          port: {{ . }}
    {{- end }}
  {{- else }}
  egress: []
  {{- end }}
{{- end }}
{{- end }}
"
    .to_owned()
}

/// Renders pre-wired Grafana Dashboard JSON (`deploy/grafana/portico-portal-dashboard.json`)
/// wired to `portico-web`'s Prometheus exposition metrics.
pub fn render_sync_grafana_dashboard(slice_ids: &[String]) -> String {
    let description = if slice_ids.is_empty() {
        "Auto-generated by portico sync — Topology 2.5 Portal operations, workflow SLAs, widget RUM, slot resilience, and audit integrity.".to_owned()
    } else {
        format!(
            "Auto-generated by portico sync for {} discovered slice(s): {}.",
            slice_ids.len(),
            slice_ids.join(", ")
        )
    };

    let panels = vec![
        grafana_panel(
            1,
            "Workflow SLA Attainment %",
            "gauge",
            (0, 0, 8, 8),
            "percent",
            vec![prom_target("A", "portico_workflow_sla_attainment_pct", "SLA Attainment %")],
            Some(vec![
                (None, "red"),
                (Some(90.0), "yellow"),
                (Some(98.0), "green"),
            ]),
        ),
        grafana_panel(
            2,
            "Open Workflow Tasks, Escalations & Pending Timers",
            "timeseries",
            (8, 0, 16, 8),
            "short",
            vec![
                prom_target("A", "sum by (status) (portico_workflow_open_tasks)", "Tasks ({{status}})"),
                prom_target("B", "portico_workflow_escalations_total", "Escalations"),
                prom_target("C", "portico_workflow_pending_timers", "Pending Timers"),
            ],
            None,
        ),
        grafana_panel(
            3,
            "Workflow Cycle Time (Avg)",
            "stat",
            (0, 8, 8, 8),
            "s",
            vec![prom_target(
                "A",
                "portico_workflow_completed_cycle_secs_avg",
                "Mean Cycle Time (s)",
            )],
            Some(vec![
            (None, "green"),
            (Some(portico_core::constants::SECS_PER_HOUR_F64), "yellow"),
            (Some(portico_core::constants::SECS_PER_DAY_F64), "red"),
        ]),
        ),
        grafana_panel(
            4,
            "Workflow Definitions & Instances Totals",
            "timeseries",
            (8, 8, 16, 8),
            "short",
            vec![
                prom_target("A", "portico_workflow_definitions_total", "Definitions"),
                prom_target(
                    "B",
                    "sum by (status) (portico_workflow_instances_total)",
                    "Instances ({{status}})",
                ),
            ],
            None,
        ),
        grafana_panel(
            5,
            "Widget RUM Mount Count & Latency",
            "timeseries",
            (0, 16, 24, 8),
            "ms",
            vec![
                prom_target(
                    "A",
                    "sum by (widget) (rate(portico_widget_mount_duration_ms_sum[5m]) / clamp_min(rate(portico_widget_mount_count[5m]), 1))",
                    "Avg Mount Latency ms ({{widget}})",
                ),
                prom_target(
                    "B",
                    "sum by (widget) (increase(portico_widget_mount_count[5m]))",
                    "Mounts ({{widget}})",
                ),
                prom_target(
                    "C",
                    "sum by (kind) (rate(portico_widget_rum_events_total[5m]))",
                    "RUM Events/s ({{kind}})",
                ),
            ],
            None,
        ),
        grafana_panel(
            6,
            "Slot Resilience & Fault Transitions",
            "timeseries",
            (0, 24, 12, 8),
            "short",
            vec![
                prom_target(
                    "A",
                    "portico_slot_health_status or portico_slot_unhealthy_active",
                    "Slot Health / Unhealthy Active",
                ),
                prom_target(
                    "B",
                    "sum by (state) (rate(portico_slot_state_transitions_total[5m]))",
                    "Transitions/s ({{state}})",
                ),
            ],
            None,
        ),
        grafana_panel(
            7,
            "Audit Chain Integrity & Decision Volume",
            "timeseries",
            (12, 24, 12, 8),
            "short",
            vec![
                prom_target(
                    "A",
                    "sum by (decision) (portico_portal_audit_records_total) or sum by (decision) (portico_audit_records_total)",
                    "Audit Decisions ({{decision}})",
                ),
                prom_target(
                    "B",
                    "rate(portico_portal_http_requests_total[5m])",
                    "Portal HTTP req/s",
                ),
                prom_target("C", "portico_portal_outbox_pending", "Outbox Pending"),
            ],
            None,
        ),
        grafana_panel(
            8,
            "Active ODCS/ODPS Contracts",
            "stat",
            (0, 32, 8, 6),
            "short",
            vec![prom_target(
                "A",
                "portico_contracts_active_total",
                "Active Contracts",
            )],
            Some(vec![(None, "blue"), (Some(1.0), "green")]),
        ),
        grafana_panel(
            9,
            "Contracts with Critical Cedar Drift",
            "stat",
            (8, 32, 8, 6),
            "short",
            vec![prom_target(
                "A",
                "portico_contracts_cedar_drift_total",
                "Critical Cedar Drift",
            )],
            Some(vec![(None, "green"), (Some(1.0), "red")]),
        ),
        grafana_panel(
            10,
            "Average Data Quality Score (%)",
            "gauge",
            (16, 32, 8, 6),
            "percent",
            vec![prom_target("A", "portico_dq_score_avg", "Avg DQ Score (%)")],
            Some(vec![
                (None, "red"),
                (Some(80.0), "yellow"),
                (Some(95.0), "green"),
            ]),
        ),
        grafana_panel(
            11,
            "Marketplace Subscriptions by Status",
            "timeseries",
            (0, 38, 24, 8),
            "short",
            vec![prom_target(
                "A",
                "sum by (status) (portico_marketplace_subscriptions_total)",
                "Subscriptions ({{status}})",
            )],
            None,
        ),
        grafana_panel(
            12,
            "Portico Cube Engine — Cache Tiers & Rollup Acceleration",
            "timeseries",
            (0, 46, 12, 8),
            "short",
            vec![
                prom_target("A", "portico_cube_l1_hits_total", "L1 Zero-Copy Arrow IPC Hits"),
                prom_target("B", "portico_cube_l2_rollup_hits_total", "L2 Cube Store Parquet Rollup Hits"),
                prom_target("C", "portico_cube_live_fallbacks_total", "Live Fallback Queries"),
                prom_target("D", "portico_cube_stale_swr_serves_total", "Stale-While-Revalidate Serves"),
            ],
            None,
        ),
        grafana_panel(
            13,
            "KEDA Autoscaling Triggers (Flight SQL, PG Wire & Refresh Workers)",
            "timeseries",
            (12, 46, 12, 8),
            "short",
            vec![
                prom_target("A", "portico_flight_active_streams", "Active Arrow Flight Streams"),
                prom_target("B", "portico_flight_query_queue_depth", "DataFusion Query Queue Depth"),
                prom_target("C", "portico_datafusion_memory_pool_utilization_ratio", "DataFusion Mem Util Ratio"),
                prom_target("D", "portico_cubesql_active_connections", "PG Wire (:5433) Active Conns"),
                prom_target("E", "portico_cube_refresh_pending_partitions", "Pending/Stale Cube Partitions"),
            ],
            None,
        ),
        grafana_panel(
            14,
            "XMLA Gateway (Excel MDX / Power BI DAX) & Databricks UC Metric View Drift",
            "timeseries",
            (0, 54, 24, 8),
            "short",
            vec![
                prom_target("A", "portico_xmla_requests_total", "XMLA SOAP Requests Total"),
                prom_target("B", "portico_uc_metric_views_total", "Governed Databricks UC Metric Views"),
                prom_target("C", "portico_uc_metric_views_drifted", "Drifted Databricks UC Metric Views"),
            ],
            Some(vec![(None, "green"), (Some(1.0), "yellow")]),
        ),
    ];

    let datasource_var = json_obj([
        ("current", json_obj([])),
        ("hide", JsonValue::Number(0.0)),
        ("includeAll", JsonValue::Bool(false)),
        ("label", JsonValue::String("Prometheus".to_owned())),
        ("multi", JsonValue::Bool(false)),
        ("name", JsonValue::String("datasource".to_owned())),
        ("options", JsonValue::Array(Vec::new())),
        ("query", JsonValue::String("prometheus".to_owned())),
        ("refresh", JsonValue::Number(1.0)),
        ("type", JsonValue::String("datasource".to_owned())),
    ]);

    let dashboard = json_obj([
        ("annotations", json_obj([("list", JsonValue::Array(Vec::new()))])),
        ("description", JsonValue::String(description)),
        ("editable", JsonValue::Bool(true)),
        ("fiscalYearStartMonth", JsonValue::Number(0.0)),
        ("graphTooltip", JsonValue::Number(1.0)),
        ("links", JsonValue::Array(Vec::new())),
        ("panels", JsonValue::Array(panels)),
        ("refresh", JsonValue::String("15s".to_owned())),
        ("schemaVersion", JsonValue::Number(39.0)),
        (
            "tags",
            JsonValue::Array(
                [
                    "portico",
                    "topology-2.5",
                    "workflows",
                    "rum",
                    "resilience",
                    "contracts",
                    "marketplace",
                ]
                .into_iter()
                .map(|t| JsonValue::String(t.to_owned()))
                .collect(),
            ),
        ),
        (
            "templating",
            json_obj([("list", JsonValue::Array(vec![datasource_var]))]),
        ),
        (
            "time",
            json_obj([
                ("from", JsonValue::String("now-1h".to_owned())),
                ("to", JsonValue::String("now".to_owned())),
            ]),
        ),
        ("timezone", JsonValue::String("browser".to_owned())),
        (
            "title",
            JsonValue::String("Portico Portal — Topology 2.5 Operations & Workflow SLAs".to_owned()),
        ),
        ("uid", JsonValue::String("portico-portal-ops".to_owned())),
        ("version", JsonValue::Number(1.0)),
    ]);

    format!("{}\n", dashboard.to_pretty_string())
}

fn json_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let map: BTreeMap<String, JsonValue> = entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    JsonValue::Object(map)
}

fn prom_target(ref_id: &str, expr: &str, legend_format: &str) -> JsonValue {
    json_obj([
        (
            "datasource",
            json_obj([
                ("type", JsonValue::String("prometheus".to_owned())),
                ("uid", JsonValue::String("${datasource}".to_owned())),
            ]),
        ),
        ("expr", JsonValue::String(expr.to_owned())),
        ("legendFormat", JsonValue::String(legend_format.to_owned())),
        ("refId", JsonValue::String(ref_id.to_owned())),
    ])
}

fn grafana_panel(
    id: u32,
    title: &str,
    panel_type: &str,
    grid: (u32, u32, u32, u32),
    unit: &str,
    targets: Vec<JsonValue>,
    thresholds: Option<Vec<(Option<f64>, &str)>>,
) -> JsonValue {
    let (x, y, w, h) = grid;
    let mut defaults = BTreeMap::new();
    defaults.insert("unit".to_owned(), JsonValue::String(unit.to_owned()));
    if let Some(steps) = thresholds {
        let step_vals = steps
            .into_iter()
            .map(|(val, color)| {
                json_obj([
                    ("color", JsonValue::String(color.to_owned())),
                    ("value", val.map_or(JsonValue::Null, JsonValue::Number)),
                ])
            })
            .collect();
        defaults.insert(
            "thresholds".to_owned(),
            json_obj([
                ("mode", JsonValue::String("absolute".to_owned())),
                ("steps", JsonValue::Array(step_vals)),
            ]),
        );
    }

    json_obj([
        (
            "datasource",
            json_obj([
                ("type", JsonValue::String("prometheus".to_owned())),
                ("uid", JsonValue::String("${datasource}".to_owned())),
            ]),
        ),
        (
            "fieldConfig",
            json_obj([
                ("defaults", JsonValue::Object(defaults)),
                ("overrides", JsonValue::Array(Vec::new())),
            ]),
        ),
        (
            "gridPos",
            json_obj([
                ("h", JsonValue::Number(f64::from(h))),
                ("w", JsonValue::Number(f64::from(w))),
                ("x", JsonValue::Number(f64::from(x))),
                ("y", JsonValue::Number(f64::from(y))),
            ]),
        ),
        ("id", JsonValue::Number(f64::from(id))),
        ("targets", JsonValue::Array(targets)),
        ("title", JsonValue::String(title.to_owned())),
        ("type", JsonValue::String(panel_type.to_owned())),
    ])
}

// ---------------------------------------------------------------------------
// Portal / BFF / Widget / CLI Scaffold Templates
// ---------------------------------------------------------------------------

/// Renders `README.md` for `portico new --kind portal`.
pub fn render_portal_readme(name: &str, ui: UiFramework, resources: ResourceSet) -> String {
    let pkg = to_kebab_case(name);
    format!(
        "# {name} — Portico Portal (Topology 2.5, powered by `portico-web`)\n\n\
- **Framework:** `portico-web` (`src/main.rs` boots `portico_web::PortalBuilder`)\n\
- **UI Framework:** `{}` · **Brand Overrides:** `static/styles/brand.css`\n\
- **Backing Resources:** postgres={}, valkey={}, kafka={}, qdrant={}\n\
- **Starter Slice & MCP Tools:** `slices/catalog_overview/` (OBO-enabled; exposes `catalog_overview.view_catalog_overview`, `catalog_overview.approve_catalog_overview`, `catalog_overview.export`, plus built-in `workflows.*` MCP tools)\n\
- **Conversational Multi-Tool AI Copilot:** built into `portico-web` (`POST /api/copilot/chat`, `POST /api/copilot/chat/stream`, `GET /api/copilot/history`, `DELETE /api/copilot/history`; optional `PORTICO_COPILOT_LLM_URL` with deterministic multi-tool Cedar OBO + HITL fallback)\n\
- **Externalized Test-Data Catalog:** `test-data/manifest.json`, `test-data/persona-experiences.json`, `test-data/workflows.json`, `test-data/workflow-instances/starter-owner.json`\n\
- **Production Packaging:** `Dockerfile` (multi-stage `rust:1-slim-bookworm` + `debian:bookworm-slim`, non-root `portico` user, `/healthz` check)\n\
- **Native Roc 0.1.0 & Pure-Roc Widgets:** `main.roc` (`web` -> `./target/roc-forge/std/main.roc`) + root `roc-forge.toml` (`out_dir = \"static/gen\"`)\n\n\
## Quickstart Commands\n\n\
```bash\n\
# 1. Generate native Roc 0.1.0 web.* stdlib stubs under target/roc-forge/std/ (gitignored)\n\
roc-forge stubs . --portico\n\n\
# 2. Boot the thin portico-web portal server (defaults to http://127.0.0.1:3040)\n\
cargo run\n\n\
# 3. Talk to the built-in Conversational Multi-Tool AI Copilot (Cedar OBO + HITL + Audit)\n\
curl -sS -X POST http://127.0.0.1:3040/api/copilot/chat \\\n\
  -H 'content-type: application/json' \\\n\
  -d '{{\"message\":\"List my authorized tools and open workflows\"}}'\n\n\
# 4. Generate & compile a pure-Roc Shadow DOM Web Component widget\n\
portico g widget portico-kpi-pulse --slice=catalog_overview --runtime=roc-wc\n\
roc-forge build slices/catalog_overview/ui/PorticoKpiPulse.roc --config roc-forge.toml --emit=js+dts --out static/gen\n\n\
# 5. Scaffold vertical slices, personas, and typed governance workflows\n\
portico g slice access-requests --lang roc --resources postgres,valkey,kafka --agent-obo\n\
portico g persona data_steward --scope subdomain --domain Finance --sub-domain Treasury\n\
portico g workflow access-review --pattern approval\n\n\
# 6. Sync derived ops/importmap artifacts and run architectural fitness + health diagnostics\n\
portico sync .\n\
portico verify .\n\
portico doctor .\n\n\
# 7. Build the production container image\n\
docker build -t {pkg}:latest .\n\
```\n",
        ui.as_str(),
        resources.postgres,
        resources.valkey,
        resources.kafka,
        resources.qdrant,
    )
}

/// Renders a production multi-stage `Dockerfile` for `portico new --kind portal`.
///
/// Uses `rust:1-slim-bookworm` for compilation and `debian:bookworm-slim` with a non-root
/// `portico` user and zero-dependency `bash` `/dev/tcp` `HEALTHCHECK` on `/healthz`.
pub fn render_portal_dockerfile(name: &str) -> String {
    let bin = to_kebab_case(name);
    format!(
        "# syntax=docker/dockerfile:1.7\n\
# Multi-stage production build for `{name}` Portico Portal Shell & Kernel BFF (:3040)\n\
# Build: `docker build -t {bin}:latest .`\n\n\
FROM rust:1-slim-bookworm AS builder\n\
WORKDIR /build\n\n\
COPY Cargo.toml Cargo.lock* ./\n\
COPY src ./src\n\
COPY slices ./slices\n\
COPY static ./static\n\
COPY test-data ./test-data\n\
COPY policies ./policies\n\n\
RUN cargo build --release --bin {bin}\n\n\
FROM debian:bookworm-slim AS runtime\n\
RUN apt-get update \\\n\
    && apt-get install -y --no-install-recommends ca-certificates \\\n\
    && rm -rf /var/lib/apt/lists/* \\\n\
    && useradd --system --uid 10001 --create-home portico\n\n\
WORKDIR /app\n\
COPY --from=builder /build/target/release/{bin} /usr/local/bin/{bin}\n\
COPY slices /app/slices\n\
COPY static /app/static\n\
COPY test-data /app/test-data\n\
COPY policies /app/policies\n\n\
ENV HOST=0.0.0.0 \\\n\
    PORT=3040 \\\n\
    PORTICO_PORTAL_BASE_DIR=/app \\\n\
    PORTICO_TEST_DATA_DIR=/app/test-data\n\n\
EXPOSE 3040\n\
USER portico\n\n\
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \\\n\
  CMD [\"bash\", \"-c\", \"exec 3<>/dev/tcp/127.0.0.1/${{PORT:-3040}} && printf 'GET /healthz HTTP/1.0\\\\r\\\\nHost: localhost\\\\r\\\\n\\\\r\\\\n' >&3 && grep -q '200 OK' <&3\"]\n\n\
ENTRYPOINT [\"/usr/local/bin/{bin}\"]\n"
    )
}

/// Renders minimal `Cargo.toml` depending on `portico-web` for `portico new --kind portal`.
pub fn render_portal_cargo_toml(name: &str) -> String {
    let pkg = to_kebab_case(name);
    format!(
        "[package]\n\
name = \"{pkg}\"\n\
version = \"0.1.0\"\n\
edition = \"2024\"\n\
description = \"Thin Topology 2.5 Portico Portal powered by portico-web\"\n\n\
[workspace]\n\n\
[dependencies]\n\
# Point to your local roc-forge checkout, or switch to a pinned git dependency:\n\
portico-core = {{ path = \"../roc-js/crates/portico-core\" }}\n\
portico-web = {{ path = \"../roc-js/crates/portico-web\" }}\n\
# portico-core = {{ git = \"https://github.com/your-org/roc-js.git\", package = \"portico-core\" }}\n\
# portico-web = {{ git = \"https://github.com/your-org/roc-js.git\", package = \"portico-web\" }}\n\
tokio = {{ version = \"1\", features = [\"full\"] }}\n"
    )
}

/// Renders a thin ~85-line `src/main.rs` booting `portico_web::PortalBuilder`
/// with a starter `data_owner` Persona Landing Page (`KpiStrip` + `WorkflowInbox`) at `/home`
/// and out-of-the-box Conversational Multi-Tool AI Copilot wiring.
pub fn render_portal_main_rs(
    name: &str,
    ui: UiFramework,
    transport: ServiceTransport,
    agent_obo: bool,
) -> String {
    let title = human_title(name);
    format!(
        "//! Thin Topology 2.5 Portico Portal for `{name}` powered by `portico-web`.\n\
//! UI: `{}` | Default transport: `{}` | AI Agent OBO: `{agent_obo}`.\n\
//! Built-in: Persona Home (`/home`), Workflows, Cedar RBAC/OBO, `/mfe/<slice>/*`,\n\
//! pure-Roc `Html` DSL SSR + Datastar morphing fragments (`portico_web::FragmentHtml`),\n\
//! and AI Copilot (`POST /api/copilot/chat`, `/api/copilot/chat/stream`, `/api/copilot/history`).\n\n\
use std::{{env, path::PathBuf, sync::Arc}};\n\n\
use portico_core::{{PersonaId, RoleName, VisualAccent}};\n\
use portico_web::{{\n\
    HealthTone, KpiCard, PersonaExperienceMeta, PersonaExperienceSpec, PersonaSectionSpec,\n\
    PortalBrand, PortalExtension, PortalState, ResolvedPrincipal, SliceRegistry,\n\
}};\n\n\
struct StarterPortalExtension;\n\n\
impl PortalExtension for StarterPortalExtension {{\n\
    fn default_obo_delegation_id(&self) -> Option<&str> {{\n\
        Some(\"obo-starter-copilot\")\n\
    }}\n\n\
    fn persona_experiences(&self) -> Vec<PersonaExperienceMeta> {{\n\
        vec![PersonaExperienceMeta {{\n\
            id: PersonaId::parse(\"data_owner\").expect(\"valid persona id\"),\n\
            label: \"Data Owner Command Center\".to_owned(),\n\
            short_label: \"Owner\".to_owned(),\n\
            tagline: \"Domain ownership, SLA health, and actionable workflow approvals.\".to_owned(),\n\
            match_roles: vec![RoleName::parse(\"data_owner\").expect(\"valid role\")],\n\
            priority: 80,\n\
            visual_accent: VisualAccent::Owner,\n\
        }}]\n\
    }}\n\n\
    fn build_persona_experience(\n\
        &self,\n\
        state: &PortalState,\n\
        resolved: &ResolvedPrincipal,\n\
        persona_id: &PersonaId,\n\
    ) -> Option<PersonaExperienceSpec> {{\n\
        let meta = self.persona_experiences().into_iter().find(|m| &m.id == persona_id)?;\n\
        Some(PersonaExperienceSpec {{\n\
            meta,\n\
            scope_label: resolved.scope.label(),\n\
            quick_actions: Vec::new(),\n\
            sections: vec![\n\
                PersonaSectionSpec::KpiStrip {{\n\
                    title: \"Domain Indicators\".to_owned(),\n\
                    subtitle: \"Live slice & governance summary\".to_owned(),\n\
                    cards: vec![KpiCard {{\n\
                        label: \"Vertical Slices\".to_owned(),\n\
                        value: state.registry.slices.len().to_string(),\n\
                        delta: \"Verified\".to_owned(),\n\
                        tone: HealthTone::Healthy,\n\
                        help_text: \"Manifest-validated slices loaded at startup\".to_owned(),\n\
                        drill_down_route: Some(\"/ops\".to_owned()),\n\
                    }}],\n\
                }},\n\
                PersonaSectionSpec::WorkflowInbox {{\n\
                    title: \"Actionable Workflow Inbox\".to_owned(),\n\
                    subtitle: \"PostgreSQL-backed approval and governance tasks\".to_owned(),\n\
                    show_timer_tick: true,\n\
                    include_closed: false,\n\
                    empty_message: \"No open workflow tasks assigned to your role.\".to_owned(),\n\
                }},\n\
            ],\n\
        }})\n\
    }}\n\
}}\n\n\
#[tokio::main]\n\
async fn main() {{\n\
    let base_dir = env::var(\"PORTICO_PORTAL_BASE_DIR\")\n\
        .ok()\n\
        .filter(|v| !v.trim().is_empty())\n\
        .map_or_else(|| PathBuf::from(env!(\"CARGO_MANIFEST_DIR\")), PathBuf::from);\n\
    let registry = SliceRegistry::load_from_dir(&base_dir);\n\
    let brand = PortalBrand {{\n\
        name: \"{title}\".to_owned(),\n\
        subtitle: \"Topology 2.5 Portico Portal\".to_owned(),\n\
        home_path: \"/home\".to_owned(),\n\
        extra_stylesheets: vec![\"/static/styles/brand.css\".to_owned()],\n\
        ..PortalBrand::default()\n\
    }};\n\n\
    portico_web::PortalBuilder::new(registry, brand, Arc::new(StarterPortalExtension))\n\
        .with_static_dir(base_dir.join(\"static\"))\n\
        .with_env_backends()\n\
        .serve_from_env(3040)\n\
        .await;\n\
}}\n",
        ui.as_str(),
        transport.as_str(),
    )
}

/// Renders `static/styles/brand.css` starter semantic token overrides for `portico new --kind portal`.
pub fn render_portal_brand_css(name: &str) -> String {
    let title = human_title(name);
    format!(
        "/* {title} — White-Label Brand & Multi-Tenant Token Overrides\n\
 * Loaded automatically after portico-web's embedded tokens.css and portal.css.\n\
 */\n\
:root {{\n\
  /* Primary Brand Scale */\n\
  --brand-dark: #0f172a;\n\
  --brand: #2563eb;\n\
  --brand-50: #eff6ff;\n\
  --brand-100: #dbeafe;\n\
  --brand-500: #2563eb;\n\
  --brand-600: #1d4ed8;\n\
  --brand-900: #0f172a;\n\
}}\n\n\
html[data-theme=\"dark\"] {{\n\
  --brand-50: #172554;\n\
  --brand-100: #1e3a8a;\n\
  --brand-900: #020617;\n\
}}\n\n\
/* Optional per-tenant accent override (zero bundle reload via html[data-tenant]) */\n\
html[data-tenant=\"sandbox\"] .portico-topbar {{\n\
  background: #1e293b;\n\
  border-bottom: 3px solid #f59e0b;\n\
}}\n"
    )
}

/// Renders `test-data/manifest.json` starter fixture catalog for `portico new --kind portal`.
pub fn render_portal_test_data_manifest(name: &str, starter_slice: &SliceId) -> String {
    let pkg = to_kebab_case(name);
    let slice = starter_slice.as_str();
    let file = format!("{}.json", to_kebab_case(slice));
    format!(
        "{{\n\
  \"schemaVersion\": \"1.0\",\n\
  \"description\": \"Self-contained starter test-data catalog for {name} vertical slices, personas, and workflows.\",\n\
  \"datasets\": [\n\
    {{\n\
      \"id\": \"{slice}\",\n\
      \"service\": \"{pkg}\",\n\
      \"file\": \"{file}\",\n\
      \"format\": \"json\"\n\
    }},\n\
    {{\n\
      \"id\": \"persona_experiences\",\n\
      \"service\": \"{pkg}\",\n\
      \"file\": \"persona-experiences.json\",\n\
      \"format\": \"json\"\n\
    }},\n\
    {{\n\
      \"id\": \"workflows\",\n\
      \"service\": \"{pkg}\",\n\
      \"file\": \"workflows.json\",\n\
      \"format\": \"json\"\n\
    }},\n\
    {{\n\
      \"id\": \"workflow_instances_starter_owner\",\n\
      \"service\": \"{pkg}\",\n\
      \"file\": \"workflow-instances/starter-owner.json\",\n\
      \"format\": \"json\",\n\
      \"kind\": \"workflow_instances\"\n\
    }}\n\
  ]\n\
}}\n"
    )
}

/// Renders starter `Cargo.toml` for BFF scaffolds.
pub fn render_bff_cargo_toml(name: &str) -> String {
    let pkg = format!("{}-bff", to_kebab_case(name));
    format!(
        "[package]\n\
name = \"{pkg}\"\n\
version = \"0.1.0\"\n\
edition = \"2024\"\n\n\
[dependencies]\n\
# Add portico-core, axum, tokio, tower-http as needed\n"
    )
}

/// Renders starter `src/main.rs` for BFF scaffolds.
pub fn render_bff_main_rs(
    name: &str,
    ui: UiFramework,
    transport: ServiceTransport,
    agent_obo: bool,
) -> String {
    format!(
        "//! Portico Portal BFF for `{name}`.\n\
//! UI: `{}` | Default slice transport: `{}` | AI Agent OBO: `{agent_obo}`.\n\n\
fn main() {{\n\
    println!(\"Portico BFF '{name}' ready (ui={}, transport={}, obo={agent_obo})\");\n\
}}\n",
        ui.as_str(),
        transport.as_str(),
        ui.as_str(),
        transport.as_str(),
    )
}

/// Renders `policies/roles.json` with the 9 canonical `Portico` roles.
pub fn render_default_roles_json() -> String {
    r#"{
  "roles": [
    { "name": "data_operations", "visualAccent": "provider", "inherits": [] },
    { "name": "data_sme", "visualAccent": "owner", "inherits": [] },
    { "name": "data_owner", "visualAccent": "owner", "inherits": [] },
    { "name": "data_steward", "visualAccent": "owner", "inherits": [] },
    { "name": "data_governor", "visualAccent": "owner", "inherits": [] },
    { "name": "enterprise_data_governor", "visualAccent": "owner", "inherits": ["data_governor"] },
    { "name": "data_consumer", "visualAccent": "consumer", "inherits": [] },
    { "name": "product_creator", "visualAccent": "creator", "inherits": [] },
    { "name": "platform_provider", "visualAccent": "provider", "inherits": [] }
  ]
}
"#
    .to_owned()
}

/// Renders `Cargo.toml` for Rust service scaffolds.
pub fn render_service_cargo_toml(name: &str) -> String {
    let pkg = to_kebab_case(name);
    format!(
        "[package]\n\
name = \"{pkg}\"\n\
version = \"0.1.0\"\n\
edition = \"2024\"\n"
    )
}

/// Renders `Cargo.toml` for Rust CLI scaffolds.
pub fn render_cli_cargo_toml(name: &str) -> String {
    let pkg = to_kebab_case(name);
    format!(
        "[package]\n\
name = \"{pkg}\"\n\
version = \"0.1.0\"\n\
edition = \"2024\"\n"
    )
}

/// Renders `src/main.rs` for Rust CLI scaffolds.
pub fn render_cli_main_rs(name: &str) -> String {
    format!(
        "//! Typed Portico CLI `{name}`.\n\n\
fn main() {{\n\
    let args: Vec<String> = std::env::args().skip(1).collect();\n\
    println!(\"{name} invoked with {{}} arg(s)\", args.len());\n\
}}\n"
    )
}

/// Renders `Main.roc` for Roc CLI scaffolds.
pub fn render_cli_main_roc(name: &str, slice_id: &SliceId) -> String {
    format!(
        "# Pure Roc 0.1.0 CLI helper for `{name}` (slice `{}`).\n\n\
import Domain\n\n\
Main :: {{}}.{{\n\
    banner : Str\n\
    banner = \"{name} (Portico Pure Roc 0.1.0 CLI)\"\n\
}}\n\n\
expect Main.banner != \"\"\n",
        slice_id.as_str(),
    )
}

/// Renders local `Portico` Dev Harness HTML for standalone `--kind widget` repos.
pub fn render_widget_dev_harness_html(tag: &WidgetTag, ui: UiFramework, zoomable: bool) -> String {
    let mode_attr = if zoomable {
        " display-mode=\"compact\""
    } else {
        ""
    };
    format!(
        "<!doctype html>\n\
<html lang=\"en\" data-ui=\"{}\" data-role=\"owner\">\n\
  <head>\n\
    <meta charset=\"utf-8\" />\n\
    <title>&lt;{}&gt; · Portico Dev Harness</title>\n\
  </head>\n\
  <body>\n\
    <main>\n\
      <{tag} entity-id=\"demo-1\" api-base=\"/mock\"{mode_attr}></{tag}>\n\
    </main>\n\
  </body>\n\
</html>\n",
        ui.as_str(),
        tag.as_str(),
        tag = tag.as_str(),
    )
}

/// Renders a Tier-3 sandboxed `<iframe>` host HTML page with allowlisted `postMessage` bridge.
pub fn render_iframe_widget_html(tag: &WidgetTag, slice: &SliceId) -> String {
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
  <head><meta charset=\"utf-8\" /><title>{}</title></head>\n\
  <body>\n\
    <div id=\"root\" data-slice=\"{}\" data-widget=\"{}\">Tier-3 Sandboxed Iframe Host</div>\n\
    <script>\n\
      window.addEventListener('message', (ev) => {{\n\
        if (ev.data && ev.data.topic === 'portico.event.v1.role_changed') {{\n\
          document.documentElement.dataset.role = ev.data.role || 'consumer';\n\
        }}\n\
      }});\n\
    </script>\n\
  </body>\n\
</html>\n",
        tag.as_str(),
        slice.as_str(),
        tag.as_str(),
    )
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn format_cedar_roles(roles: &[RoleName]) -> String {
    match roles {
        [] => "principal in Role::\"data_owner\"".to_owned(),
        [single] => format!("principal in Role::\"{}\"", single.as_str()),
        many => {
            let list = many
                .iter()
                .map(|r| format!("Role::\"{}\"", r.as_str()))
                .collect::<Vec<_>>()
                .join(", ");
            format!("principal in [{list}]")
        }
    }
}

pub(crate) fn human_title(raw: &str) -> String {
    raw.split(['_', '-', ' '])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Embedded zero-dependency TypeScript BFF HMAC-SHA-256 & Cedar identity SDK (`sdk/ts/portico-slice-auth.ts`).
pub fn render_ts_slice_auth_sdk() -> String {
    include_str!("../../../sdk/ts/portico-slice-auth.ts").to_owned()
}

/// Embedded zero-dependency Python 3 BFF HMAC-SHA-256 & Cedar identity SDK (`sdk/python/portico_slice_auth.py`).
pub fn render_python_slice_auth_sdk() -> String {
    include_str!("../../../sdk/python/portico_slice_auth.py").to_owned()
}

/// Renders a zero-dependency native TypeScript Node.js HTMX/Datastar `<portico-render-slot>` server.
pub fn render_node_ts_render_slot_server(slice_id: &SliceId) -> String {
    let s = slice_id.as_str();
    let title = human_title(s);
    format!(
        r##"// Polyglot TypeScript / Node.js HTMX/Datastar HTML-fragment vertical slice (`{s}`).
// Run natively on Node.js >= 22.6 (zero npm dependencies): `node service/server.ts`

import http from "node:http";
import type {{ Server }} from "node:http";
import type {{ AddressInfo }} from "node:net";
import {{ fileURLToPath }} from "node:url";
import {{
  canonicalBffMessage,
  escapeHtml,
  parsePorticoIdentity,
  signBffHeaders,
  verifyBffSignature,
}} from "./portico-slice-auth.ts";
import type {{ PorticoIdentity }} from "./portico-slice-auth.ts";

export {{ canonicalBffMessage, escapeHtml, parsePorticoIdentity, signBffHeaders, verifyBffSignature }};
export type SlotIdentity = PorticoIdentity;

export interface SlotItem {{
  readonly id: string;
  readonly title: string;
  readonly venue: string;
  readonly status: "OPEN" | "DONE";
}}

export class SliceStore {{
  private seq = 1;
  private tick = 0;
  private items: SlotItem[] = [
    {{ id: "ITEM-1", title: "{title} initial record", venue: "IEX", status: "OPEN" }},
  ];

  list(rlsVenue: string): readonly SlotItem[] {{
    const rls = rlsVenue.trim().toUpperCase();
    return rls ? this.items.filter((i) => i.venue.toUpperCase() === rls) : this.items;
  }}

  add(title: string, venue: string): SlotItem {{
    this.seq += 1;
    const item: SlotItem = {{
      id: `ITEM-${{this.seq}}`,
      title: title.trim().slice(0, 80) || "Untitled",
      venue: venue.trim().toUpperCase() || "IEX",
      status: "OPEN",
    }};
    this.items = [item, ...this.items].slice(0, 32);
    return item;
  }}

  nextTickerHtml(): string {{
    this.tick += 1;
    return `<span class="pill pill-success mono" data-tick="${{this.tick}}">TS SSE #${{this.tick}} · ${{this.items.length}} items</span>`;
  }}
}}

function renderRow(item: SlotItem): string {{
  const id = escapeHtml(item.id);
  return (
    `<div class="w-row w-card" id="item-${{id}}" data-pt-key="${{id}}">` +
    `<span class="pill mono">${{id}}</span>` +
    `<span class="pill mono">${{escapeHtml(item.venue)}}</span>` +
    `<strong>${{escapeHtml(item.title)}}</strong>` +
    `<span class="pill pill-primary mono">${{item.status}}</span>` +
    `</div>`
  );
}}

export function renderFragment(store: SliceStore, id: SlotIdentity): string {{
  const rows = store.list(id.rlsVenue).map(renderRow).join("");
  const form = id.canWrite
    ? `<form class="w-inline" data-pt-post="/mfe/{s}/items" data-pt-target="#slot-items" data-pt-swap="afterbegin">` +
      `<input class="btn btn-sm" type="text" name="title" required placeholder="Add item..." />` +
      `<button class="btn btn-sm btn-primary" type="submit">Add</button>` +
      `</form>`
    : `<span class="pill pill-warning mono">Read-Only (Cedar)</span>`;

  return (
    `<div class="w-stack" data-slice="{s}" data-backend="node-ts">` +
    `<div class="w-row">` +
    `<span class="pill pill-primary mono">{title} · TYPESCRIPT NODE RENDER SLOT</span>` +
    `<div id="slot-ticker">${{store.nextTickerHtml()}}</div>` +
    `</div>` +
    `<div id="slot-items" class="w-stack">${{rows}}</div>` +
    `${{form}}` +
    `</div>`
  );
}}

export function createSliceServer(store = new SliceStore()): Server {{
  return http.createServer(async (req, res) => {{
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const method = (req.method || "GET").toUpperCase();
    const id = parsePorticoIdentity(req.headers);

    if (method === "GET" && url.pathname === "/healthz") {{
      const body = JSON.stringify({{ status: "ok", slice: "{s}", runtime: "node-ts" }});
      res.writeHead(200, {{ "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) }});
      res.end(body);
      return;
    }}
    const trustErr = verifyBffSignature(method, url.pathname, req.headers);
    if (trustErr) {{
      res.writeHead(401, {{ "Content-Type": "text/html; charset=utf-8" }});
      res.end(`<div class="portico-restricted" data-trust-error="ERR_UNTRUSTED_CALLER">${{escapeHtml(trustErr)}}</div>`);
      return;
    }}
    if (method === "GET" && url.pathname === "/fragment") {{
      const html = renderFragment(store, id);
      res.writeHead(200, {{ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }});
      res.end(html);
      return;
    }}
    if (method === "POST" && url.pathname === "/items") {{
      if (!id.canWrite) {{
        res.writeHead(403, {{ "Content-Type": "text/html; charset=utf-8" }});
        res.end(`<div class="portico-restricted">Cedar write denied</div>`);
        return;
      }}
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      const item = store.add(params.get("title") || "", id.rlsVenue || "IEX");
      res.writeHead(201, {{ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }});
      res.end(renderRow(item));
      return;
    }}
    if (method === "GET" && url.pathname === "/sse") {{
      res.writeHead(200, {{
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      }});
      const push = () => {{
        const payload = JSON.stringify({{ selector: "#slot-ticker", mode: "morph", html: store.nextTickerHtml() }});
        res.write(`event: portico-patch-elements\ndata: ${{payload}}\n\n`);
      }};
      push();
      const timer = setInterval(push, 2000);
      req.on("close", () => clearInterval(timer));
      return;
    }}
    res.writeHead(404, {{ "Content-Type": "text/plain" }});
    res.end("not found");
  }});
}}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {{
  const port = Number.parseInt(process.env.PORT || "4044", 10);
  const server = createSliceServer();
  server.listen(port, "127.0.0.1", () => {{
    const addr = server.address() as AddressInfo | null;
    console.log(`{s}-svc (TypeScript Node) listening on http://127.0.0.1:${{addr?.port ?? port}}`);
  }});
}}
"##
    )
}

/// Renders a native `node --test` unit test suite for a TypeScript render-slot service.
pub fn render_node_ts_render_slot_test(slice_id: &SliceId) -> String {
    let s = slice_id.as_str();
    format!(
        r#"import test from "node:test";
import assert from "node:assert/strict";
import type {{ AddressInfo }} from "node:net";
import {{ createSliceServer, signBffHeaders, SliceStore }} from "./server.ts";

test("{s} renders HTML fragment and enforces Cedar write gating", async () => {{
  const server = createSliceServer(new SliceStore());
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  try {{
    const unsignedRes = await fetch(`http://127.0.0.1:${{port}}/fragment`, {{
      headers: {{ "X-Portico-Principal": "alice", "X-Portico-Can-Write": "true" }},
    }});
    assert.equal(unsignedRes.status, 401);

    const fragRes = await fetch(`http://127.0.0.1:${{port}}/fragment`, {{
      headers: signBffHeaders("GET", "/fragment", {{ "X-Portico-Principal": "alice", "X-Portico-Can-Write": "true" }}),
    }});
    assert.equal(fragRes.status, 200);
    const html = await fragRes.text();
    assert.ok(html.includes('data-slice="{s}"'));
    assert.ok(html.includes('data-pt-post="/mfe/{s}/items"'));

    const denyRes = await fetch(`http://127.0.0.1:${{port}}/items`, {{
      method: "POST",
      headers: signBffHeaders("POST", "/items", {{ "X-Portico-Principal": "bob", "X-Portico-Can-Write": "false" }}),
      body: "title=Denied",
    }});
    assert.equal(denyRes.status, 403);
  }} finally {{
    server.close();
  }}
}});
"#
    )
}

/// Renders a zero-dependency Python 3 stdlib HTMX/Datastar `<portico-render-slot>` server.
pub fn render_python_render_slot_server(slice_id: &SliceId) -> String {
    let s = slice_id.as_str();
    let title = human_title(s);
    format!(
        r##"#!/usr/bin/env python3
"""Polyglot Python 3 stdlib HTMX/Datastar HTML-fragment vertical slice (`{s}`)."""

import html
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from portico_slice_auth import (
    canonical_bff_message,
    parse_portico_identity,
    sign_bff_headers,
    verify_bff_signature,
)


class SliceStore:
    def __init__(self) -> None:
        self.seq = 1
        self.tick = 0
        self.items = [{{"id": "ITEM-1", "title": "{title} initial record", "venue": "IEX"}}]

    def list_items(self, rls_venue: str) -> list[dict[str, str]]:
        rls = rls_venue.strip().upper()
        return [i for i in self.items if not rls or i["venue"].upper() == rls]

    def add_item(self, title: str, venue: str) -> dict[str, str]:
        self.seq += 1
        item = {{
            "id": f"ITEM-{{self.seq}}",
            "title": (title.strip()[:80] or "Untitled"),
            "venue": (venue.strip().upper() or "IEX"),
        }}
        self.items.insert(0, item)
        return item

    def next_ticker(self) -> str:
        self.tick += 1
        return f'<span class="pill pill-success mono">Py SSE #{{self.tick}} · {{len(self.items)}} items</span>'


def render_row(item: dict[str, str]) -> str:
    oid = html.escape(item["id"])
    return (
        f'<div class="w-row w-card" id="item-{{oid}}" data-pt-key="{{oid}}">'
        f'<span class="pill mono">{{oid}}</span>'
        f'<span class="pill mono">{{html.escape(item["venue"])}}</span>'
        f'<strong>{{html.escape(item["title"])}}</strong>'
        f"</div>"
    )


def render_fragment(store: SliceStore, rls_venue: str, can_write: bool) -> str:
    rows = "".join(render_row(i) for i in store.list_items(rls_venue))
    form = (
        '<form class="w-inline" data-pt-post="/mfe/{s}/items" data-pt-target="#slot-items" data-pt-swap="afterbegin">'
        '<input class="btn btn-sm" type="text" name="title" required placeholder="Add item..." />'
        '<button class="btn btn-sm btn-primary" type="submit">Add</button>'
        "</form>"
        if can_write
        else '<span class="pill pill-warning mono">Read-Only (Cedar)</span>'
    )
    return (
        '<div class="w-stack" data-slice="{s}" data-backend="python">'
        '<div class="w-row">'
        '<span class="pill pill-primary mono">{title} · PYTHON RENDER SLOT</span>'
        f'<div id="slot-ticker">{{store.next_ticker()}}</div>'
        "</div>"
        f'<div id="slot-items" class="w-stack">{{rows}}</div>'
        f"{{form}}"
        "</div>"
    )


def make_handler(store: SliceStore):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, content_type: str, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/healthz":
                self._send(200, "application/json", json.dumps({{"status": "ok", "slice": "{s}"}}))
                return
            trust_err = verify_bff_signature("GET", path, self.headers)
            if trust_err:
                self._send(401, "text/html; charset=utf-8", f'<div class="portico-restricted" data-trust-error="ERR_UNTRUSTED_CALLER">{{html.escape(trust_err)}}</div>')
                return
            rls = self.headers.get("X-Portico-Rls-Venue", "")
            can_write = self.headers.get("X-Portico-Can-Write", "true").lower() == "true"
            if path == "/fragment":
                self._send(200, "text/html; charset=utf-8", render_fragment(store, rls, can_write))
            elif path == "/sse":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    for _ in range(300):
                        payload = json.dumps({{"selector": "#slot-ticker", "mode": "morph", "html": store.next_ticker()}})
                        self.wfile.write(f"event: portico-patch-elements\ndata: {{payload}}\n\n".encode("utf-8"))
                        self.wfile.flush()
                        time.sleep(2.0)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            else:
                self._send(404, "text/plain", "not found")

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            trust_err = verify_bff_signature("POST", path, self.headers)
            if trust_err:
                self._send(401, "text/html; charset=utf-8", f'<div class="portico-restricted" data-trust-error="ERR_UNTRUSTED_CALLER">{{html.escape(trust_err)}}</div>')
                return
            if path != "/items":
                self._send(404, "text/plain", "not found")
                return
            if self.headers.get("X-Portico-Can-Write", "true").lower() != "true":
                self._send(403, "text/html; charset=utf-8", '<div class="portico-restricted">Cedar write denied</div>')
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = parse_qs(raw)
            rls = self.headers.get("X-Portico-Rls-Venue", "")
            item = store.add_item(form.get("title", [""])[0], rls or "IEX")
            self._send(201, "text/html; charset=utf-8", render_row(item))

    return Handler


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "4045"))
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(SliceStore()))
    print(f"{s}-svc (Python 3) listening on http://127.0.0.1:{{port}}", flush=True)
    srv.serve_forever()
"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use portico_core::PolicySet;

    #[test]
    fn generated_manifest_and_cedar_pass_portico_core_validation() {
        let slice = SliceId::parse("access_requests").unwrap();
        let tag = WidgetTag::parse("portico-access-requests-card").unwrap();
        let resources = ResourceSet {
            postgres: true,
            valkey: true,
            kafka: true,
            qdrant: true,
        };
        let manifest = build_slice_manifest(
            &slice,
            SliceImpl::Roc,
            ServiceTransport::ConnectRpc,
            resources,
            CompositionPolicy::Fixed,
            NavGroup::Govern,
            true,
            Some((&tag, WidgetRuntime::RocWc, true, "PorticoAccessRequestsCard")),
        );

        let json = manifest.to_json_pretty();
        let parsed = CapabilityManifest::from_json(&json).expect("valid JSON round-trip");
        assert!(
            parsed.validate_manifest().is_empty(),
            "generated manifest must have zero fitness violations"
        );

        let roles = vec![
            RoleName::parse("data_governor").unwrap(),
            RoleName::parse("data_owner").unwrap(),
        ];
        let cedar = render_cedar_policy(
            &slice,
            &roles,
            true,
            &manifest.security.agent_policy.human_approval_actions,
        );
        let policy_set = PolicySet::parse(&cedar).expect("generated Cedar must parse cleanly");
        assert!(
            policy_set.validate_slice_namespace(&slice).is_ok(),
            "generated Cedar must pass slice namespace check"
        );
    }

    #[test]
    fn generated_workspace_manifest_bus_widget_and_toml_match_portico_contract() {
        let main_roc = render_workspace_main_roc();
        assert!(main_roc.contains("package [] {"));
        assert!(main_roc.contains("web: \"./target/roc-forge/std/main.roc\""));

        let gitignore = render_gitignore();
        assert!(gitignore.contains("target/"));

        let slice = SliceId::parse("access_requests").unwrap();
        let domain = render_domain_roc(&slice, true);
        assert!(domain.contains("|> List.keep_if"));
        assert!(!domain.contains("var $"), "Domain.roc must not use imperative var $ loops");

        let portico_bus = render_portico_bus_roc();
        assert!(portico_bus.contains("PorticoCmd :="));
        assert!(portico_bus.contains("PorticoQuery :="));
        assert!(portico_bus.contains("PorticoEvent :="));
        assert!(portico_bus.contains("PureContentAddressed"));
        assert!(portico_bus.contains("topic_of_cmd"));
        assert!(portico_bus.contains("to_detail_json"));
        assert!(portico_bus.contains("|> List.keep_if"));
        assert!(portico_bus.contains("expect {"));
        assert!(!portico_bus.contains("var $"), "PorticoBus.roc must not use imperative var $ loops");

        let tag = WidgetTag::parse("portico-trades-grid").unwrap();
        let plain_widget = render_widget_roc(
            "PorticoTradesGrid",
            &tag,
            &slice,
            UiFramework::Wa,
            MountKind::None,
            None,
            true,
        );
        assert!(plain_widget.contains("import web.Attr"));
        assert!(plain_widget.contains("import web.Html"));
        assert!(plain_widget.contains("import web.JsJson"));
        assert!(plain_widget.contains("import web.Ui"));
        assert!(
            !plain_widget.contains("import web.ArrowBus"),
            "non-Arrow widget must not import web.ArrowBus"
        );
        assert!(plain_widget.contains("view : Model -> Html.VNode(Msg)"));
        assert!(plain_widget.contains("Html.div("));
        assert!(plain_widget.contains("Html.span("));
        assert!(plain_widget.contains("Html.button("));
        assert!(plain_widget.contains("Attr.class("));
        assert!(plain_widget.contains("Attr.on_click("));
        assert!(plain_widget.contains("Ui.get_attr("));
        assert!(plain_widget.contains("|>"));
        assert!(!plain_widget.contains("var $"), "widget must contain zero var $ loops");
        assert!(!plain_widget.contains("Ui.VNode"), "widget must use Html.VNode, not Ui.VNode");

        let arrow_widget = render_widget_roc(
            "PorticoTradesGrid",
            &tag,
            &slice,
            UiFramework::Daisy,
            MountKind::AgGrid,
            Some(ArrowMode::Paged),
            true,
        );
        assert!(arrow_widget.contains("import web.ArrowBus"));
        assert!(arrow_widget.contains("ArrowBus.stats_json({})"));
        assert!(arrow_widget.contains("Html.mount(\"ag-grid-host\""));
        assert!(!arrow_widget.contains("var $"));

        let toml = render_roc_js_toml("PorticoTradesGrid", &tag, true, MountKind::AgGrid);
        assert!(
            !toml.contains("include ="),
            "roc-forge.toml must not list legacy per-slice stdlib stub includes"
        );
        assert!(toml.contains("[extern.ArrowBus]"));
        assert!(toml.contains("from = \"@portico/arrow-bus\""));
        assert!(toml.contains("subscribe_arrow_json = \"subscribeArrowJson\""));
        assert!(toml.contains("request_arrow_page_json = \"requestArrowPageJson\""));
        assert!(toml.contains("unsubscribe_arrow = \"unsubscribeArrow\""));
        assert!(toml.contains("stats_json = \"arrowBusStatsJson\""));
        assert!(toml.contains("[component.portico-trades-grid]"));

        let mise = render_mise_toml("demo", UiFramework::Wa, SliceImpl::Roc, ResourceSet::default());
        assert!(mise.contains("roc-forge stubs . --portico"));

        let importmap = render_importmap(&[]);
        for (specifier, target) in [
            ("@roc-forge/runtime", "/static/shared/roc-runtime.js"),
            ("@roc-forge/wc", "/static/shared/roc-web-component.js"),
            ("@portico/arrow-bus", "/static/shared/portico-arrow-bus.js"),
            ("@portico/render-slot", "/static/shared/portico-render-slot.js"),
            ("@portico/slot-resilience", "/static/shared/portico-slot-resilience.js"),
            ("@portico/bus-replay", "/static/shared/portico-bus-replay.js"),
            ("@portico/telemetry", "/static/shared/portico-telemetry.js"),
            ("@portico/offline-queue", "/static/shared/portico-offline-queue.js"),
            ("@portico/split-pane", "/static/shared/portico-split-pane.js"),
            ("@portico/i18n", "/static/shared/portico-i18n.js"),
            ("@portico/shell", "/static/shared/portico-portal-shell.js"),
        ] {
            let expected = format!("\"{specifier}\": \"{target}\"");
            assert!(
                importmap.contains(&expected),
                "import map must resolve {specifier} to {target}"
            );
        }
    }

    #[test]
    fn thin_portal_templates_reference_portico_web_brand_and_test_data() {
        let cargo = render_portal_cargo_toml("my-portal");
        assert!(cargo.contains("name = \"my-portal\""));
        assert!(cargo.contains("portico-core = { path ="));
        assert!(cargo.contains("portico-web = { path ="));
        assert!(cargo.contains("# portico-web = { git ="));
        assert!(cargo.contains("tokio ="));

        let main_rs = render_portal_main_rs(
            "my-portal",
            UiFramework::Wa,
            ServiceTransport::InProcess,
            true,
        );
        assert!(main_rs.contains("PersonaExperienceMeta"));
        assert!(main_rs.contains("PersonaExperienceSpec"));
        assert!(main_rs.contains("PersonaSectionSpec::KpiStrip"));
        assert!(main_rs.contains("PersonaSectionSpec::WorkflowInbox"));
        assert!(main_rs.contains("PersonaId::parse(\"data_owner\")"));
        assert!(main_rs.contains("home_path: \"/home\".to_owned()"));
        assert!(main_rs.contains("portico_web::PortalBuilder::new(registry, brand, Arc::new(StarterPortalExtension))"));
        assert!(main_rs.contains(".with_static_dir(base_dir.join(\"static\"))"));
        assert!(main_rs.contains(".serve_from_env(3040)"));
        assert!(main_rs.contains("/static/styles/brand.css"));
        assert!(
            main_rs.lines().count() <= 90,
            "thin portal src/main.rs should stay concise, got {} lines",
            main_rs.lines().count()
        );

        let brand_css = render_portal_brand_css("my-portal");
        assert!(brand_css.contains("--brand-500:"));
        assert!(brand_css.contains("html[data-theme=\"dark\"]"));
        assert!(brand_css.contains("html[data-tenant=\"sandbox\"]"));

        let slice = SliceId::parse("catalog_overview").unwrap();
        let test_manifest = render_portal_test_data_manifest("my-portal", &slice);
        assert!(test_manifest.contains("\"schemaVersion\": \"1.0\""));
        assert!(test_manifest.contains("\"id\": \"catalog_overview\""));
        assert!(test_manifest.contains("\"id\": \"persona_experiences\""));
        assert!(test_manifest.contains("\"id\": \"workflows\""));
        assert!(test_manifest.contains("\"id\": \"workflow_instances_starter_owner\""));
        assert!(test_manifest.contains("\"file\": \"workflow-instances/starter-owner.json\""));
        assert!(test_manifest.contains("\"kind\": \"workflow_instances\""));
        assert!(test_manifest.contains("\"service\": \"my-portal\""));

        let dockerfile = render_portal_dockerfile("my-portal");
        assert!(dockerfile.contains("FROM rust:1-slim-bookworm AS builder"));
        assert!(dockerfile.contains("FROM debian:bookworm-slim AS runtime"));
        assert!(dockerfile.contains("useradd --system --uid 10001 --create-home portico"));
        assert!(dockerfile.contains("USER portico"));
        assert!(dockerfile.contains("COPY slices /app/slices"));
        assert!(dockerfile.contains("COPY static /app/static"));
        assert!(dockerfile.contains("COPY test-data /app/test-data"));
        assert!(dockerfile.contains("HEALTHCHECK"));
        assert!(dockerfile.contains("/dev/tcp/127.0.0.1/${PORT:-3040}"));
        assert!(dockerfile.contains("GET /healthz HTTP/1.0"));
        assert!(dockerfile.contains("ENTRYPOINT [\"/usr/local/bin/my-portal\"]"));

        let readme = render_portal_readme("my-portal", UiFramework::Wa, ResourceSet::default());
        for cmd in [
            "portico g widget",
            "portico g slice",
            "portico g persona",
            "portico g workflow",
            "portico sync",
            "portico verify",
            "portico doctor",
            "docker build",
            "POST /api/copilot/chat",
            "POST /api/copilot/chat/stream",
            "GET /api/copilot/history",
            "DELETE /api/copilot/history",
            "roc-forge build",
        ] {
            assert!(readme.contains(cmd), "portal README must document `{cmd}`");
        }
        assert!(main_rs.contains("POST /api/copilot/chat"));
        assert!(main_rs.contains("/api/copilot/chat/stream"));
        assert!(main_rs.contains("/api/copilot/history"));
        assert!(main_rs.contains("default_obo_delegation_id"));

        let tag = WidgetTag::parse("portico-catalog-overview-card").unwrap();
        let portal_toml = render_portal_roc_js_toml("PorticoCatalogOverviewCard", &tag, false);
        assert!(portal_toml.contains("out_dir = \"static/gen\""));
        assert!(portal_toml.contains("[extern.PorticoPortal]"));
        assert!(portal_toml.contains("[extern.ArrowBus]"));
        assert!(portal_toml.contains("[component.portico-catalog-overview-card]"));
        assert!(portal_toml.contains("module = \"PorticoCatalogOverviewCard\""));
    }

    #[test]
    fn pure_roc_widget_template_has_aria_landmarks_shadow_styling_and_expect_tests() {
        let slice = SliceId::parse("catalog_overview").unwrap();
        let tag = WidgetTag::parse("portico-kpi-pulse").unwrap();
        let src = render_widget_roc(
            "PorticoKpiPulse",
            &tag,
            &slice,
            UiFramework::Wa,
            MountKind::None,
            None,
            false,
        );

        for required in [
            "import web.Attr",
            "import web.Html",
            "import web.Ui",
            "Model :",
            "Msg :",
            "init : List(Ui.AttrEntry) -> (Model, List(Ui.Cmd(Msg)))",
            "update : Model, Msg -> (Model, List(Ui.Cmd(Msg)))",
            "view : Model -> Html.VNode(Msg)",
            "Attr.role(\"region\")",
            "Attr.aria_label(\"Portico Kpi Pulse\")",
            "Html.header(",
            "Html.footer(",
            "Attr.role(\"status\")",
            "Attr.attr(\"aria-live\", \"polite\")",
            "Attr.type_(\"button\")",
            "Attr.style(",
            "expect {",
        ] {
            assert!(src.contains(required), "widget template missing `{required}`");
        }
        let lower = src.to_ascii_lowercase();
        for forbidden in ["caspian", "nasdaq", "trading", "trades", "aapl", "msft"] {
            assert!(
                !lower.contains(forbidden),
                "widget template must not contain `{forbidden}`"
            );
        }
    }

    #[test]
    fn pure_roc_ssr_views_template_is_domain_neutral_and_wires_hypermedia() {
        let slice = SliceId::parse("catalog_overview").unwrap();
        let src = render_views_roc(&slice);

        for required in [
            "CatalogOverviewViews :: {}.",
            "import web.Attr",
            "import web.Html",
            "render_list_html : ListModel -> Str",
            "Html.to_html(view_list(model))",
            "Attr.hm_get(\"/api/catalog-overview/fragments/list\")",
            "Attr.hm_target(\"#catalog-overview-list-region\")",
            "Attr.hm_swap(\"morph\")",
            "Attr.hm_trigger(\"input delay:150ms, search\")",
            "Attr.hm_push_url(\"q\")",
            "Attr.hm_key(item.id)",
            "expect {",
        ] {
            assert!(src.contains(required), "views template missing `{required}`");
        }
        let lower = src.to_ascii_lowercase();
        for forbidden in ["caspian", "nasdaq", "trading", "trades", "aapl", "msft"] {
            assert!(
                !lower.contains(forbidden),
                "views template must not contain `{forbidden}`"
            );
        }
    }

}
