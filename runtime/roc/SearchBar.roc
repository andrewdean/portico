# Pure Roc 0.1.0 Web Component: `<portico-search-bar>` (Portal-Wide Hybrid Search + ACL Pre-Filtering)
# - Calls `GET /api/search?principal=...&q=...&facet=...`
# - Renders ACL-trimmed facet counts AND hybrid Dense + Sparse RRF score badges
# - Supports Quick-Peek Drawer (`portico.cmd.v1.quick_peek`) and Deep Link (`portico.cmd.v1.navigate`)

import web.Attr
import web.Html
import web.Js
import web.JsJson
import web.Ui

SearchBar :: {}.{
    FacetItem : {
        key : Str,
        label : Str,
        count : U64,
    }

    HitItem : {
        id : Str,
        entity_type : Str,
        title : Str,
        description : Str,
        classification : Str,
        rrf_score : Str,
        dense_score : Str,
        sparse_score : Str,
        deep_link_route : Str,
        drawer_summary : Str,
    }

    Model : {
        api_base : Str,
        principal : Str,
        query : Str,
        facet : Str,
        open : Bool,
        loading : Bool,
        total_accessible : U64,
        homonym_hint : Str,
        facets : List(FacetItem),
        hits : List(HitItem),
    }

    Msg : [
        AttrChanged(Str, Str),
        OpenPanel,
        ClosePanel,
        QueryChanged(Str),
        KeyDown(Str),
        SelectFacet(Str),
        FetchOk(Str, Str),
        FetchErr(Str, Str),
        WindowEvent(Str, Str),
        QuickPeek(HitItem),
        DeepLink(Str),
        OpenFullSearch,
    ]

    full_search_route : Str, Str -> Str
    full_search_route = |query, facet| {
        q_part = if query != "" { "q=${Js.encode_uri(query)}" } else { "" }
        type_part = if facet != "" and facet != "all" { "type=${Js.encode_uri(facet)}" } else { "" }
        if q_part != "" and type_part != "" {
            "/search?${q_part}&${type_part}"
        } else if q_part != "" {
            "/search?${q_part}"
        } else if type_part != "" {
            "/search?${type_part}"
        } else {
            "/search"
        }
    }

    fetch_search : Str, Str, Str, Str -> Ui.Cmd(Msg)
    fetch_search = |api_base, principal, q, facet| {
        url = "${api_base}/api/search?principal=${Js.encode_uri(principal)}&q=${Js.encode_uri(q)}&facet=${Js.encode_uri(facet)}"
        Ui.fetch_text("search", url)
    }

    init : List(Ui.AttrEntry) -> (Model, List(Ui.Cmd(Msg)))
    init = |attrs| {
        api_base = Ui.get_attr(attrs, "api-base")
        principal = Ui.get_attr(attrs, "principal")
        model = {
            api_base,
            principal,
            query: "",
            facet: "all",
            open: False,
            loading: False,
            total_accessible: 0,
            homonym_hint: "",
            facets: [],
            hits: [],
        }
        (model, [fetch_search(api_base, principal, "", "all")])
    }

    prop_str : Js.Val, Str -> Str
    prop_str = |obj, key|
        Js.get_prop(obj, key)
        |> Try.map_ok(Js.to_str)
        |> Try.ok_or("")

    prop_u64 : Js.Val, Str -> U64
    prop_u64 = |obj, key|
        Js.get_prop(obj, key)
        |> Try.map_ok(Js.to_u64)
        |> Try.ok_or(0.U64)

    decode_facets : JsJson.Doc -> List(FacetItem)
    decode_facets = |doc|
        JsJson.get_list(doc, "facets")
        |> Try.ok_or([])
        |> List.map(|item| {
            key: prop_str(item, "key"),
            label: prop_str(item, "label"),
            count: prop_u64(item, "count"),
        })

    decode_hits : JsJson.Doc -> List(HitItem)
    decode_hits = |doc|
        JsJson.get_list(doc, "hits")
        |> Try.ok_or([])
        |> List.map(|item| {
            id: prop_str(item, "id"),
            entity_type: prop_str(item, "entity_type"),
            title: prop_str(item, "title"),
            description: prop_str(item, "description"),
            classification: prop_str(item, "classification"),
            rrf_score: prop_str(item, "rrf_score"),
            dense_score: prop_str(item, "dense_score"),
            sparse_score: prop_str(item, "sparse_score"),
            deep_link_route: prop_str(item, "deep_link_route"),
            drawer_summary: prop_str(item, "drawer_summary"),
        })

    update : Model, Msg -> (Model, List(Ui.Cmd(Msg)))
    update = |model, msg| match msg {
        AttrChanged("principal", next_p) => (
            { ..model, principal: next_p, loading: True },
            [fetch_search(model.api_base, next_p, model.query, model.facet)],
        )

        AttrChanged(_, _) => (model, [])

        OpenPanel => (
            { ..model, open: True, loading: True },
            [fetch_search(model.api_base, model.principal, model.query, model.facet)],
        )

        ClosePanel => ({ ..model, open: False }, [])

        QueryChanged(next_q) => (
            { ..model, query: next_q, open: True, loading: True },
            [fetch_search(model.api_base, model.principal, next_q, model.facet)],
        )

        KeyDown("Enter") => {
            route = full_search_route(model.query, model.facet)
            detail = "{\"route\":\"${route}\",\"principal\":\"${model.principal}\"}"
            (
                { ..model, open: False },
                [Ui.dispatch_event("portico.cmd.v1.navigate", detail, True)],
            )
        }

        KeyDown("Escape") => ({ ..model, open: False }, [])

        KeyDown(_) => (model, [])

        SelectFacet(next_facet) => (
            { ..model, facet: next_facet, open: True, loading: True },
            [fetch_search(model.api_base, model.principal, model.query, next_facet)],
        )

        OpenFullSearch => {
            route = full_search_route(model.query, model.facet)
            detail = "{\"route\":\"${route}\",\"principal\":\"${model.principal}\"}"
            (
                { ..model, open: False },
                [Ui.dispatch_event("portico.cmd.v1.navigate", detail, True)],
            )
        }

        WindowEvent("revocation", _) => (
            { ..model, loading: True },
            [fetch_search(model.api_base, model.principal, model.query, model.facet)],
        )

        WindowEvent("open_search", _) => (
            { ..model, open: True, loading: True },
            [fetch_search(model.api_base, model.principal, model.query, model.facet)],
        )

        WindowEvent("close_search", _) => ({ ..model, open: False }, [])

        WindowEvent(_, _) => (model, [])

        QuickPeek(hit) => {
            detail = "{\"id\":\"${hit.id}\",\"entity_type\":\"${hit.entity_type}\",\"title\":\"${hit.title}\",\"summary\":\"${hit.drawer_summary}\",\"classification\":\"${hit.classification}\",\"route\":\"${hit.deep_link_route}\",\"rrf_score\":\"${hit.rrf_score}\"}"
            (
                { ..model, open: False },
                [Ui.dispatch_event("portico.cmd.v1.quick_peek", detail, True)],
            )
        }

        DeepLink(route) => {
            detail = "{\"route\":\"${route}\",\"principal\":\"${model.principal}\"}"
            (
                { ..model, open: False },
                [Ui.dispatch_event("portico.cmd.v1.navigate", detail, True)],
            )
        }

        FetchOk("search", body) => match JsJson.parse(body) {
            Ok(doc) => {
                total = match JsJson.get_u64(doc, "total_accessible") {
                    Ok(n) => n
                    Err(_) => 0.U64
                }
                hint = match JsJson.get_str(doc, "homonym_hint") {
                    Ok(s) => s
                    Err(_) => ""
                }
                (
                    {
                        ..model,
                        loading: False,
                        total_accessible: total,
                        homonym_hint: hint,
                        facets: decode_facets(doc),
                        hits: decode_hits(doc),
                    },
                    [],
                )
            }
            Err(_) => ({ ..model, loading: False }, [])
        }

        FetchOk(_, _) => (model, [])
        FetchErr(_, _) => ({ ..model, loading: False }, [])
    }

    subscriptions : Model -> List(Ui.Sub)
    subscriptions = |_| [
        Ui.win_event_sub("revocation", "portico.event.v1.revocation_changed"),
        Ui.win_event_sub("open_search", "portico.cmd.v1.open_search"),
        Ui.win_event_sub("close_search", "portico.cmd.v1.close_search"),
    ]

    render_facet_chip : Str, Str, Str, U64 -> Html.VNode(Msg)
    render_facet_chip = |active, key, label, count| {
        cls = if active == key { "w-filter-chip is-active" } else { "w-filter-chip" }
        Html.button(
            [
                Attr.class(cls),
                Attr.data("facet", key),
                Attr.data("facet-count", count.to_str()),
                Attr.on_click(SelectFacet(key)),
            ],
            [Html.text("${label} (${count.to_str()})")],
        )
    }

    render_hit : HitItem -> Html.VNode(Msg)
    render_hit = |hit|
        Html.div([Attr.class("sb-hit"), Attr.data("hit-id", hit.id)], [
            Html.div([Attr.class("w-row")], [
                Html.span([Attr.class("sb-hit-title")], [Html.text(hit.title)]),
                Html.span([Attr.class("pill pill-info mono portico-ui-debug")], [
                    Html.text("RRF ${hit.rrf_score} · D ${hit.dense_score} · S ${hit.sparse_score}"),
                ]),
            ]),
            Html.div([Attr.class("sb-hit-desc")], [Html.text(hit.description)]),
            Html.div([Attr.class("w-row")], [
                Html.div([Attr.class("w-inline")], [
                    Html.span([Attr.class("pill")], [Html.text(hit.entity_type)]),
                    Html.span([Attr.class("pill pill-primary")], [Html.text(hit.classification)]),
                ]),
                Html.div([Attr.class("w-inline")], [
                    Html.button(
                        [Attr.class("btn btn-sm"), Attr.data("quick-peek", hit.id), Attr.on_click(QuickPeek(hit))],
                        [Html.text("Quick-Peek Drawer")],
                    ),
                    Html.button(
                        [Attr.class("btn btn-primary btn-sm"), Attr.data("deep-link", hit.id), Attr.on_click(DeepLink(hit.deep_link_route))],
                        [Html.text("Deep Link")],
                    ),
                ]),
            ]),
        ])

    view : Model -> Html.VNode(Msg)
    view = |model| {
        input_bar = Html.div([Attr.class("sb-input-row")], [
            Html.input(
                [
                    Attr.class("sb-input"),
                    Attr.type_("search"),
                    Attr.placeholder("Search datasets, metrics, glossary, workflows…"),
                    Attr.value(model.query),
                    Attr.aria_label("Global Hybrid Search"),
                    Attr.on_focus(OpenPanel),
                    Attr.on_input(|q| QueryChanged(q)),
                    Attr.on_event("keydown", |ev| KeyDown(prop_str(ev, "key"))),
                ],
                [],
            ),
            Html.span([Attr.class("sb-kbd")], [Html.text("⌘K")]),
        ])

        panel =
            if model.open {
                facet_chips =
                    model.facets
                    |> List.map(|f| render_facet_chip(model.facet, f.key, f.label, f.count))
                    |> List.prepend(render_facet_chip(model.facet, "all", "All", model.total_accessible))

                hit_nodes =
                    model.hits
                    |> List.map(render_hit)

                results_body =
                    if hit_nodes.is_empty() {
                        Html.div([Attr.class("text-muted")], [
                            Html.text("No matching results found."),
                        ])
                    } else {
                        Html.div([Attr.class("w-stack")], hit_nodes)
                    }

                cta_label =
                    if model.query != "" {
                        "Open Full Search & Facets for \"${model.query}\" (${model.total_accessible.to_str()} accessible) →"
                    } else {
                        "Open Full Search & Facets (${model.total_accessible.to_str()} accessible) →"
                    }

                homonym_banner =
                    if model.homonym_hint != "" {
                        Html.button(
                            [
                                Attr.class("w-filter-chip is-active"),
                                Attr.style("width", "100%"),
                                Attr.style("text-align", "left"),
                                Attr.data("homonym-hint", "true"),
                                Attr.on_click(OpenFullSearch),
                            ],
                            [Html.text(model.homonym_hint)],
                        )
                    } else {
                        Html.none({})
                    }

                Html.div([Attr.class("sb-panel"), Attr.data("search-panel", "open")], [
                    Html.div([Attr.class("w-row")], [
                        Html.span([Attr.class("pill pill-accent")], [
                            Html.span([Attr.class("portico-ui-debug")], [Html.text("Qdrant ACL Pre-Filtered · ")]),
                            Html.text("${model.total_accessible.to_str()} accessible"),
                        ]),
                        Html.button([Attr.class("portico-slot-btn"), Attr.on_click(ClosePanel)], [Html.text("Close")]),
                    ]),
                    homonym_banner,
                    Html.div([Attr.class("w-inline")], facet_chips),
                    results_body,
                    Html.div([Attr.class("w-row"), Attr.style("justify-content", "space-between"), Attr.style("align-items", "center"), Attr.style("padding-top", "8px"), Attr.style("border-top", "1px solid var(--border-subtle)")], [
                        Html.span([Attr.class("text-muted"), Attr.style("font-size", "11.5px")], [
                            Html.text("Press Enter for faceted search, synonyms & homonym disambiguation"),
                        ]),
                        Html.button(
                            [
                                Attr.class("btn btn-primary btn-sm"),
                                Attr.data("open-full-search", "true"),
                                Attr.on_click(OpenFullSearch),
                            ],
                            [Html.text(cta_label)],
                        ),
                    ]),
                ])
            } else {
                Html.none({})
            }

        Html.div([Attr.class("sb-wrap")], [input_bar, panel])
    }
}

expect {
    (m_empty, _) = SearchBar.init([])
    (m0, init_cmds) = SearchBar.init([{ name: "principal", value: "viewer" }])
    (m1, q_cmds) = SearchBar.update(m0, QueryChanged("orders"))
    sample = "{\"total_accessible\":5,\"facets\":[{\"key\":\"dataset\",\"label\":\"Datasets\",\"count\":2},{\"key\":\"access_request\",\"label\":\"Access Requests\",\"count\":2},{\"key\":\"policy\",\"label\":\"Cedar Policies\",\"count\":1}],\"hits\":[{\"id\":\"acme.orders\",\"entity_type\":\"dataset\",\"title\":\"acme.orders\",\"description\":\"Order records\",\"classification\":\"CONFIDENTIAL\",\"rrf_score\":0.0328,\"dense_score\":0.95,\"sparse_score\":0.8,\"deep_link_route\":\"/catalog?item=ORD-1\",\"drawer_summary\":\"Orders dataset\"}]}"
    (m2, _) = SearchBar.update(m1, FetchOk("search", sample))
    hit_opt = m2.hits.get(0)
    peek_ok = match hit_opt {
        Ok(h) => {
            (m3, peek_cmds) = SearchBar.update(m2, QuickPeek(h))
            !m3.open and peek_cmds.len() == 1
        }
        Err(_) => False
    }
    m_empty.principal == ""
        and m0.principal == "viewer"
        and init_cmds.len() == 1
        and q_cmds.len() == 1
        and m2.total_accessible == 5
        and m2.facets.len() == 3
        and m2.hits.len() == 1
        and peek_ok
}
