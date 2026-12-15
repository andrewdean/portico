# Pure Roc 0.1.0 Web Component: `<portico-workflow-form>` (Unified Start & Task Typed ADT Form)
# - Renders schema-driven workflow Start forms (`mode="start"`) AND Task forms (`mode="task"`)
#   inside Shadow DOM (`portico-base` stylesheet).
# - Enforces compile-time phantom typestate via `PorticoWorkflow`:
#     `FormState(Dirty) --parse_form--> Try(FormState(Validated), FormState(Dirty))`
#     `to_submit_payload_json : Str, FormState(Validated) -> Str`
#     `to_start_payload_json  : Str, FormState(Validated) -> Str`
# - Supports Phase 1 Rich Domain ADT Inputs backed by `FormTypes`:
#     1. `TaxonomyScope`       -> Searchable hierarchical Domain / Sub-Domain tree (`/api/forms/options/taxonomy`)
#     2. `CertificationPeriod` -> Calendar Year (`1000..=9999`) selector + `Q1..Q4` radiogroup
#     3. `SlaScope`            -> Cascading live Datasets/Products & SLA dimensions checklist (`/api/forms/options/sla-scope`)
# - Displays inline field-level validation errors without issuing network requests on invalid input.
# - Submits via `PorticoPortal.post_json` and dispatches:
#     * `portico.event.v1.workflow_task_submitted` (`mode="task"`)
#     * `portico.event.v1.workflow_started`        (`mode="start"`)

import web.Attr
import web.PorticoPortal
import web.Html
import web.Js
import web.JsJson
import web.Ui
import FormTypes
import PorticoWorkflow

WorkflowForm :: {}.{
    default_period_year : U16
    default_period_year = 2026.U16

    default_period_quarter : Str
    default_period_quarter = "Q4"

    default_period_str : Str
    default_period_str = "2026-Q4"

    TaxonomySubOpt : {
        id : Str,
        domain_id : Str,
        name : Str,
        stewards : Str,
        smes : Str,
        asset_count : U64,
        dq_pct : U64,
        tone : Str,
    }

    TaxonomyDomainOpt : {
        id : Str,
        code : Str,
        name : Str,
        owners : Str,
        asset_count : U64,
        sub_domains : List(TaxonomySubOpt),
    }

    SlaDimOpt : {
        key : Str,
        label : Str,
        target : Str,
        observed : Str,
        status : Str,
    }

    SlaScopeItemOpt : {
        asset_kind : Str,
        asset_id : Str,
        name : Str,
        sub_domain : Str,
        classification : Str,
        dq_score : U64,
        status : Str,
        freshness : Str,
        sla_dimensions : List(SlaDimOpt),
    }

    EntityOpt : {
        entity_kind : Str,
        id : Str,
        name : Str,
        domain : Str,
        classification : Str,
        dq_score : U64,
        subtitle : Str,
    }

    SchemaTargetOpt : {
        target_kind : Str,
        id : Str,
        name : Str,
        data_type : Str,
        classification : Str,
        cls_policy : Str,
        detail : Str,
    }

    SliceOpt : {
        id : Str,
        name : Str,
        tier : Str,
        widget_count : U64,
        route_count : U64,
    }

    DelegationOpt : {
        agent_id : Str,
        delegation_id : Str,
        subject_name : Str,
        ceiling : Str,
        revoked : Bool,
    }

    ContractSlaOpt : {
        property : Str,
        label : Str,
        current_value : Str,
        observed : Str,
    }

    OptionLoadState : [Idle, Loading, Loaded, Failed(Str)]

    Model : {
        api_base : Str,
        mode : Str,
        def_id : Str,
        task_id : Str,
        submit_url : Str,
        success_event : Str,
        submit_label : Str,
        principal : Str,
        task_kind : Str,
        schema_json : Str,
        initial_values_json : Str,
        actions_json : Str,
        read_only : Bool,
        schema : Try(PorticoWorkflow.FormSchema, Str),
        form_state : PorticoWorkflow.FormState(PorticoWorkflow.Dirty),
        actions : List(PorticoWorkflow.TaskActionSpec),
        submitting : Bool,
        submitted_outcome : Str,
        notice : Str,
        submit_error : Str,
        taxonomy_status : OptionLoadState,
        taxonomy_domains : List(TaxonomyDomainOpt),
        taxonomy_search : Str,
        expanded_domains : List(Str),
        sla_scope_key : Str,
        sla_scope_status : OptionLoadState,
        sla_scope_items : List(SlaScopeItemOpt),
        entities_status : OptionLoadState,
        entities : List(EntityOpt),
        entity_searches : List({ key : Str, query : Str }),
        schema_target_key : Str,
        schema_target_status : OptionLoadState,
        schema_targets : List(SchemaTargetOpt),
        schema_target_search : Str,
        slices_status : OptionLoadState,
        slices : List(SliceOpt),
        delegations_status : OptionLoadState,
        delegations : List(DelegationOpt),
        action_options : List(Str),
        contract_slas_key : Str,
        contract_slas_status : OptionLoadState,
        contract_slas : List(ContractSlaOpt),
    }

    Msg : [
        AttrChanged(Str, Str),
        FieldChanged(Str, Str),
        ToggleMultiOption(Str, Str),
        TaxonomySearchChanged(Str),
        ToggleDomainExpand(Str),
        SelectTaxonomyScope(Str, Str, Str),
        SelectPeriodYear(Str, Str),
        SelectPeriodQuarter(Str, Str),
        ToggleSlaAsset(Str, Str, Str),
        ToggleSlaDimension(Str, Str, Str, Str),
        SlaSelectAll(Str),
        SlaSelectWatch(Str),
        SlaClearAll(Str),
        SlaNotesChanged(Str, Str),
        EntitySearchChanged(Str, Str),
        SelectEntityRef(Str, Str),
        SchemaTargetSearchChanged(Str),
        SelectSchemaTarget(Str, Str),
        SelectClassification(Str, Str),
        SelectMeasurePreset(Str, Str),
        SlaTargetChanged(Str, Str),
        BumpSemVer(Str, Str),
        SelectPartition(Str, Str),
        SelectSlice(Str, Str),
        SelectDelegation(Str, Str, Str, Str),
        ToggleActionScope(Str, Str),
        FetchOk(Str, Str),
        FetchErr(Str, Str),
        ClickAction(Str),
        SubmitOk(Str, Str),
        SubmitErr(Str),
        WindowEvent(Str, Str),
    ]

    parse_read_only : Str -> Bool
    parse_read_only = |raw| {
        t = PorticoWorkflow.ascii_lower(raw.trim())
        t == "true" or t == "1" or t == "yes"
    }

    normalize_mode : Str -> Str
    normalize_mode = |raw| {
        t = PorticoWorkflow.ascii_lower(raw.trim())
        if t == "start" {
            "start"
        } else if t == "endpoint" {
            "endpoint"
        } else if t == "preview" {
            "preview"
        } else {
            "task"
        }
    }

    # --- Pure-Roc Option JSON Decoders (work identically in native `roc test` & browser JS) ---

    decode_taxonomy_options_json : Str -> Try(List(TaxonomyDomainOpt), Str)
    decode_taxonomy_options_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid taxonomy options JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            match PorticoWorkflow.obj_raw(root, "domains") {
                Err(_) => Err("Missing 'domains' array in taxonomy options response")
                Ok(arr) => {
                    doms =
                        PorticoWorkflow.json_array_items(arr)
                        |> List.keep_if(|it| it.trim().starts_with("{"))
                        |> List.map(|dom_json| {
                            de = PorticoWorkflow.json_object_entries(dom_json)
                            dom_id = PorticoWorkflow.obj_str(de, "id")
                            subs = match PorticoWorkflow.obj_raw(de, "sub_domains") {
                                Err(_) => []
                                Ok(sarr) =>
                                    PorticoWorkflow.json_array_items(sarr)
                                    |> List.keep_if(|s| s.trim().starts_with("{"))
                                    |> List.map(|sub_json| {
                                        se = PorticoWorkflow.json_object_entries(sub_json)
                                        {
                                            id: PorticoWorkflow.obj_str(se, "id"),
                                            domain_id: dom_id,
                                            name: PorticoWorkflow.obj_str(se, "name"),
                                            stewards: PorticoWorkflow.obj_str(se, "stewards"),
                                            smes: PorticoWorkflow.obj_str(se, "smes"),
                                            asset_count: PorticoWorkflow.obj_u64(se, "asset_count", 0.U64),
                                            dq_pct: PorticoWorkflow.obj_u64(se, "dq_pct", 100.U64),
                                            tone: PorticoWorkflow.obj_str(se, "tone"),
                                        }
                                    })
                            }
                            {
                                id: dom_id,
                                code: PorticoWorkflow.obj_str(de, "code"),
                                name: PorticoWorkflow.obj_str(de, "name"),
                                owners: PorticoWorkflow.obj_str(de, "owners"),
                                asset_count: PorticoWorkflow.obj_u64(de, "asset_count", 0.U64),
                                sub_domains: subs,
                            }
                        })
                    Ok(doms)
                }
            }
        }
    }

    decode_sla_scope_options_json : Str -> Try(List(SlaScopeItemOpt), Str)
    decode_sla_scope_options_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid SLA scope options JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            match PorticoWorkflow.obj_raw(root, "items") {
                Err(_) => Err("Missing 'items' array in SLA scope options response")
                Ok(arr) => {
                    items =
                        PorticoWorkflow.json_array_items(arr)
                        |> List.keep_if(|it| it.trim().starts_with("{"))
                        |> List.map(|item_json| {
                            ie = PorticoWorkflow.json_object_entries(item_json)
                            dims = match PorticoWorkflow.obj_raw(ie, "sla_dimensions") {
                                Err(_) => []
                                Ok(darr) =>
                                    PorticoWorkflow.json_array_items(darr)
                                    |> List.keep_if(|d| d.trim().starts_with("{"))
                                    |> List.map(|dim_json| {
                                        dme = PorticoWorkflow.json_object_entries(dim_json)
                                        {
                                            key: PorticoWorkflow.obj_str(dme, "key"),
                                            label: PorticoWorkflow.obj_str(dme, "label"),
                                            target: PorticoWorkflow.obj_str(dme, "target"),
                                            observed: PorticoWorkflow.obj_str(dme, "observed"),
                                            status: PorticoWorkflow.obj_str(dme, "status"),
                                        }
                                    })
                            }
                            {
                                asset_kind: PorticoWorkflow.obj_str(ie, "asset_kind"),
                                asset_id: PorticoWorkflow.obj_str(ie, "asset_id"),
                                name: PorticoWorkflow.obj_str(ie, "name"),
                                sub_domain: PorticoWorkflow.obj_str(ie, "sub_domain"),
                                classification: PorticoWorkflow.obj_str(ie, "classification"),
                                dq_score: PorticoWorkflow.obj_u64(ie, "dq_score", 100.U64),
                                status: PorticoWorkflow.obj_str(ie, "status"),
                                freshness: PorticoWorkflow.obj_str(ie, "freshness"),
                                sla_dimensions: dims,
                            }
                        })
                    Ok(items)
                }
            }
        }
    }

    # --- Wire String Helpers for ADT Inputs ---

    split_wire_and_label : Str -> { wire : Str, label : Str }
    split_wire_and_label = |raw| {
        trimmed = raw.trim()
        if trimmed.is_empty() {
            { wire: "", label: "" }
        } else {
            parts = trimmed.split_on("::")
            wire = (parts.get(0.U64) |> Try.ok_or("")).trim()
            label = (parts.get(1.U64) |> Try.ok_or("")).trim()
            { wire, label }
        }
    }

    extract_scope_ids : Str -> { domain_id : Str, sub_domain_id : Str }
    extract_scope_ids = |raw| {
        info = split_wire_and_label(raw)
        match FormTypes.parse_taxonomy_scope_wire(info.wire, DomainOrSubDomain) {
            Ok(sc) => {
                domain_id: FormTypes.taxonomy_scope_domain_id(sc),
                sub_domain_id: FormTypes.taxonomy_scope_sub_domain_id(sc),
            }
            Err(_) => { domain_id: "", sub_domain_id: "" }
        }
    }

    parse_period_parts : Str -> { year : Str, quarter : Str }
    parse_period_parts = |raw|
        match FormTypes.parse_period_str(raw) {
            Ok(p) => {
                year: FormTypes.calendar_year_value(FormTypes.period_year(p)).to_str(),
                quarter: FormTypes.quarter_to_str(FormTypes.period_quarter(p)),
            }
            Err(_) => {
                year: default_period_year.to_str(),
                quarter: default_period_quarter,
            }
        }

    SlaWireEntry : { asset_kind : Str, asset_id : Str, dims : List(Str) }

    parse_sla_wire_parts : Str -> { entries : List(SlaWireEntry), notes : Str }
    parse_sla_wire_parts = |raw| {
        s = raw.trim()
        if s.is_empty() {
            { entries: [], notes: "" }
        } else {
            split_notes = s.split_on("||")
            items_part = split_notes.get(0.U64) |> Try.ok_or("")
            notes_part = (split_notes.get(1.U64) |> Try.ok_or("")).trim()
            entries =
                items_part.split_on(";")
                |> List.map(|it| it.trim())
                |> List.keep_if(|it| !it.is_empty())
                |> List.fold(
                    [],
                    |acc, entry| {
                        cols = entry.split_on("|")
                        kind = (cols.get(0.U64) |> Try.ok_or("dataset")).trim()
                        aid = (cols.get(1.U64) |> Try.ok_or("")).trim()
                        dims_raw = (cols.get(2.U64) |> Try.ok_or("")).trim()
                        dims =
                            dims_raw.split_on("+")
                            |> List.map(|d| d.trim())
                            |> List.keep_if(|d| !d.is_empty())
                        if aid.is_empty() or dims.is_empty() {
                            acc
                        } else {
                            acc.append({ asset_kind: kind, asset_id: aid, dims })
                        }
                    },
                )
            { entries, notes: notes_part }
        }
    }

    encode_sla_wire_parts : List(SlaWireEntry), Str -> Str
    encode_sla_wire_parts = |entries, notes| {
        items_str =
            entries
            |> List.keep_if(|e| !e.asset_id.is_empty() and !e.dims.is_empty())
            |> List.map(|e| "${e.asset_kind}|${e.asset_id}|${e.dims |> Str.join_with("+")}")
            |> Str.join_with(";")
        n_trim = notes.trim()
        if items_str.is_empty() {
            ""
        } else if n_trim.is_empty() {
            items_str
        } else {
            "${items_str}||${n_trim}"
        }
    }

    # --- Schema Inspection & Auto-Hydration Helpers ---

    decode_entities_options_json : Str -> Try(List(EntityOpt), Str)
    decode_entities_options_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid entities options JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            match PorticoWorkflow.obj_raw(root, "items") {
                Err(_) => Err("Missing 'items' array in entities options response")
                Ok(arr) => {
                    items =
                        PorticoWorkflow.json_array_items(arr)
                        |> List.keep_if(|it| it.trim().starts_with("{"))
                        |> List.map(|item_json| {
                            ie = PorticoWorkflow.json_object_entries(item_json)
                            {
                                entity_kind: PorticoWorkflow.obj_str(ie, "entity_kind"),
                                id: PorticoWorkflow.obj_str(ie, "id"),
                                name: PorticoWorkflow.obj_str(ie, "name"),
                                domain: PorticoWorkflow.obj_str(ie, "domain"),
                                classification: PorticoWorkflow.obj_str(ie, "classification"),
                                dq_score: PorticoWorkflow.obj_u64(ie, "dq_score", 100.U64),
                                subtitle: PorticoWorkflow.obj_str(ie, "subtitle"),
                            }
                        })
                    Ok(items)
                }
            }
        }
    }

    decode_schema_targets_options_json : Str -> Try(List(SchemaTargetOpt), Str)
    decode_schema_targets_options_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid schema targets options JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            match PorticoWorkflow.obj_raw(root, "items") {
                Err(_) => Err("Missing 'items' array in schema targets options response")
                Ok(arr) => {
                    items =
                        PorticoWorkflow.json_array_items(arr)
                        |> List.keep_if(|it| it.trim().starts_with("{"))
                        |> List.map(|item_json| {
                            ie = PorticoWorkflow.json_object_entries(item_json)
                            {
                                target_kind: PorticoWorkflow.obj_str(ie, "target_kind"),
                                id: PorticoWorkflow.obj_str(ie, "id"),
                                name: PorticoWorkflow.obj_str(ie, "name"),
                                data_type: PorticoWorkflow.obj_str(ie, "data_type"),
                                classification: PorticoWorkflow.obj_str(ie, "classification"),
                                cls_policy: PorticoWorkflow.obj_str(ie, "cls_policy"),
                                detail: PorticoWorkflow.obj_str(ie, "detail"),
                            }
                        })
                    Ok(items)
                }
            }
        }
    }

    get_entity_search : List({ key : Str, query : Str }), Str -> Str
    get_entity_search = |entries, key| {
        var $found = ""
        for e in entries {
            if e.key == key {
                $found = e.query
                break
            }
        }
        $found
    }

    set_entity_search : List({ key : Str, query : Str }), Str, Str -> List({ key : Str, query : Str })
    set_entity_search = |entries, key, query| {
        filtered = entries |> List.drop_if(|e| e.key == key)
        filtered.append({ key, query })
    }

    schema_has_entity_ref_field : Try(PorticoWorkflow.FormSchema, Str) -> Bool
    schema_has_entity_ref_field = |schema_res| match schema_res {
        Err(_) => False
        Ok(sc) =>
            sc.fields
            |> List.any(|f| match f.kind {
                EntityRef(_) => True
                _ => False
            })
    }

    decode_slices_options_json : Str -> Try(List(SliceOpt), Str)
    decode_slices_options_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid slices JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            match PorticoWorkflow.obj_raw(root, "items") {
                Err(_) => Err("Missing 'items' array in slices response")
                Ok(arr) => {
                    items =
                        PorticoWorkflow.json_array_items(arr)
                        |> List.keep_if(|it| it.trim().starts_with("{"))
                        |> List.map(|j| {
                            e = PorticoWorkflow.json_object_entries(j)
                            {
                                id: PorticoWorkflow.obj_str(e, "id"),
                                name: PorticoWorkflow.obj_str(e, "name"),
                                tier: PorticoWorkflow.obj_str(e, "tier"),
                                widget_count: PorticoWorkflow.obj_u64(e, "widget_count", 0.U64),
                                route_count: PorticoWorkflow.obj_u64(e, "route_count", 0.U64),
                            }
                        })
                    Ok(items)
                }
            }
        }
    }

    decode_delegations_options_json : Str -> Try({ delegations : List(DelegationOpt), actions : List(Str) }, Str)
    decode_delegations_options_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid delegations JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            dels = match PorticoWorkflow.obj_raw(root, "delegations") {
                Err(_) => []
                Ok(arr) =>
                    PorticoWorkflow.json_array_items(arr)
                    |> List.keep_if(|it| it.trim().starts_with("{"))
                    |> List.map(|j| {
                        e = PorticoWorkflow.json_object_entries(j)
                        {
                            agent_id: PorticoWorkflow.obj_str(e, "agent_id"),
                            delegation_id: PorticoWorkflow.obj_str(e, "delegation_id"),
                            subject_name: PorticoWorkflow.obj_str(e, "subject_name"),
                            ceiling: PorticoWorkflow.obj_str(e, "ceiling"),
                            revoked: PorticoWorkflow.obj_bool(e, "revoked", False),
                        }
                    })
            }
            acts = match PorticoWorkflow.obj_raw(root, "actions") {
                Err(_) => []
                Ok(arr) =>
                    PorticoWorkflow.json_array_items(arr)
                    |> List.map(PorticoWorkflow.json_unquote)
                    |> List.keep_if(|s| !s.is_empty())
            }
            Ok({ delegations: dels, actions: acts })
        }
    }

    decode_contract_slas_json : Str -> Try(List(ContractSlaOpt), Str)
    decode_contract_slas_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Invalid contract SLAs JSON")
        } else {
            root = PorticoWorkflow.json_object_entries(t)
            match PorticoWorkflow.obj_raw(root, "items") {
                Err(_) => Err("Missing 'items' array in SLAs response")
                Ok(arr) => {
                    items =
                        PorticoWorkflow.json_array_items(arr)
                        |> List.keep_if(|it| it.trim().starts_with("{"))
                        |> List.map(|j| {
                            e = PorticoWorkflow.json_object_entries(j)
                            {
                                property: PorticoWorkflow.obj_str(e, "property"),
                                label: PorticoWorkflow.obj_str(e, "label"),
                                current_value: PorticoWorkflow.obj_str(e, "current_value"),
                                observed: PorticoWorkflow.obj_str(e, "observed"),
                            }
                        })
                    Ok(items)
                }
            }
        }
    }

    schema_has_slice_field : Try(PorticoWorkflow.FormSchema, Str) -> Bool
    schema_has_slice_field = |schema_res| match schema_res {
        Err(_) => False
        Ok(sc) => sc.fields |> List.any(|f| match f.kind { SliceRef => True, _ => False })
    }

    schema_has_delegation_field : Try(PorticoWorkflow.FormSchema, Str) -> Bool
    schema_has_delegation_field = |schema_res| match schema_res {
        Err(_) => False
        Ok(sc) =>
            sc.fields
            |> List.any(|f| match f.kind {
                DelegationRef(_) | ActionScopes => True
                _ => False
            })
    }

    schema_sla_target_parent_field : Try(PorticoWorkflow.FormSchema, Str) -> Try(Str, [None])
    schema_sla_target_parent_field = |schema_res| match schema_res {
        Err(_) => Err(None)
        Ok(sc) => {
            var $found = Err(None)
            for f in sc.fields {
                match f.kind {
                    SlaTarget(cfg) =>
                        if !cfg.parent_entity_field.is_empty() {
                            $found = Ok(cfg.parent_entity_field)
                            break
                        }
                    _ => {}
                }
            }
            $found
        }
    }

    sync_sla_weakened_flags : Try(PorticoWorkflow.FormSchema, Str), PorticoWorkflow.FormState(PorticoWorkflow.Dirty) -> PorticoWorkflow.FormState(PorticoWorkflow.Dirty)
    sync_sla_weakened_flags = |schema_res, st| match schema_res {
        Err(_) => st
        Ok(sc) =>
            sc.fields
            |> List.fold(
                st,
                |acc, f| match f.kind {
                    SlaTarget(cfg) =>
                        if cfg.compare_against_field.is_empty() or cfg.sync_weakened_field.is_empty() {
                            acc
                        } else {
                            prop_name =
                                if cfg.property_field.is_empty() {
                                    "freshness"
                                } else {
                                    PorticoWorkflow.get_entry(acc, cfg.property_field)
                                }
                            cur_raw = PorticoWorkflow.get_entry(acc, cfg.compare_against_field)
                            prop_raw = PorticoWorkflow.get_entry(acc, PorticoWorkflow.field_key_str(f.key))
                            match (FormTypes.parse_sla_target(cur_raw), FormTypes.parse_sla_target(prop_raw)) {
                                (Ok(c), Ok(p)) => match FormTypes.is_sla_weakened(prop_name, c, p) {
                                    Ok(is_w) => PorticoWorkflow.set_entry_str(acc, cfg.sync_weakened_field, if is_w { "true" } else { "false" })
                                    Err(_) => acc
                                }
                                _ => acc
                            }
                        }
                    _ => acc
                },
            )
    }

    schema_target_binding_info : Try(PorticoWorkflow.FormSchema, Str) -> Try({ parent_field : Str, kinds_csv : Str }, [None])
    schema_target_binding_info = |schema_res| match schema_res {
        Err(_) => Err(None)
        Ok(sc) => {
            var $found = Err(None)
            for f in sc.fields {
                match f.kind {
                    SchemaTarget(cfg) => {
                        parent_field =
                            if !cfg.parent_entity_field.is_empty() {
                                cfg.parent_entity_field
                            } else {
                                "dataset"
                            }
                        kinds_csv =
                            cfg.allowed_kinds
                            |> List.map(FormTypes.schema_target_kind_to_str)
                            |> Str.join_with(",")
                        $found = Ok({ parent_field, kinds_csv })
                        break
                    }
                    _ => {}
                }
            }
            $found
        }
    }

    clear_dependent_schema_targets : Try(PorticoWorkflow.FormSchema, Str), Str, PorticoWorkflow.FormState(PorticoWorkflow.Dirty) -> PorticoWorkflow.FormState(PorticoWorkflow.Dirty)
    clear_dependent_schema_targets = |schema_res, changed_key, st| match schema_res {
        Err(_) => st
        Ok(sc) =>
            sc.fields
            |> List.fold(
                st,
                |acc, f| match f.kind {
                    SchemaTarget(cfg) => {
                        parent = if cfg.parent_entity_field.is_empty() { "dataset" } else { cfg.parent_entity_field }
                        if parent == changed_key {
                            PorticoWorkflow.set_entry_str(acc, PorticoWorkflow.field_key_str(f.key), "")
                        } else {
                            acc
                        }
                    }
                    _ => acc
                },
            )
    }

    schema_has_taxonomy_field : Try(PorticoWorkflow.FormSchema, Str) -> Bool
    schema_has_taxonomy_field = |schema_res| match schema_res {
        Err(_) => False
        Ok(sc) =>
            sc.fields
            |> List.any(|f| match f.kind {
                TaxonomyScope(_) => True
                _ => False
            })
    }

    schema_sla_source_field : Try(PorticoWorkflow.FormSchema, Str) -> Try(Str, [None])
    schema_sla_source_field = |schema_res| match schema_res {
        Err(_) => Err(None)
        Ok(sc) => {
            var $found = Err(None)
            for f in sc.fields {
                match f.kind {
                    SlaScope(cfg) => {
                        if !cfg.source_scope_field.is_empty() {
                            $found = Ok(cfg.source_scope_field)
                        } else {
                            $found = Ok("domain_name")
                        }
                        break
                    }
                    _ => {}
                }
            }
            $found
        }
    }

    clear_dependent_sla_fields : Try(PorticoWorkflow.FormSchema, Str), Str, PorticoWorkflow.FormState(PorticoWorkflow.Dirty) -> PorticoWorkflow.FormState(PorticoWorkflow.Dirty)
    clear_dependent_sla_fields = |schema_res, changed_key, st| match schema_res {
        Err(_) => st
        Ok(sc) =>
            sc.fields
            |> List.fold(
                st,
                |acc, f| match f.kind {
                    SlaScope(cfg) => {
                        src = if cfg.source_scope_field.is_empty() { "domain_name" } else { cfg.source_scope_field }
                        if src == changed_key {
                            PorticoWorkflow.set_entry_str(acc, PorticoWorkflow.field_key_str(f.key), "")
                        } else {
                            acc
                        }
                    }
                    _ => acc
                },
            )
    }

    apply_period_defaults : PorticoWorkflow.FormSchema, PorticoWorkflow.FormState(PorticoWorkflow.Dirty) -> PorticoWorkflow.FormState(PorticoWorkflow.Dirty)
    apply_period_defaults = |schema, st|
        schema.fields
        |> List.fold(
            st,
            |acc, f| match f.kind {
                CertificationPeriod(cfg) => {
                    key_s = PorticoWorkflow.field_key_str(f.key)
                    cur = PorticoWorkflow.get_entry(acc, key_s).trim()
                    if cur.is_empty() and cfg.default_current {
                        PorticoWorkflow.set_entry_str(acc, key_s, default_period_str)
                    } else {
                        acc
                    }
                }
                _ => acc
            },
        )

    rebuild_form : Str, Str -> (Try(PorticoWorkflow.FormSchema, Str), PorticoWorkflow.FormState(PorticoWorkflow.Dirty))
    rebuild_form = |schema_raw, init_raw|
        if schema_raw.trim().is_empty() {
            (Err("Waiting for workflow form schema…"), PorticoWorkflow.empty_dirty({}))
        } else {
            match PorticoWorkflow.decode_schema_json(schema_raw) {
                Ok(schema) => {
                    init_vals = PorticoWorkflow.decode_initial_values_json(init_raw)
                    dirty0 = PorticoWorkflow.init_dirty(schema, init_vals)
                    (Ok(schema), apply_period_defaults(schema, dirty0))
                }
                Err(msg) => (Err(msg), PorticoWorkflow.empty_dirty({}))
            }
        }

    ensure_hydrations : Model -> (Model, List(Ui.Cmd(Msg)))
    ensure_hydrations = |model| {
        var $m = model
        var $cmds = []
        prin_q = Js.encode_uri($m.principal)

        if schema_has_taxonomy_field($m.schema) {
            match $m.taxonomy_status {
                Idle => {
                    url = "${$m.api_base}/api/forms/options/taxonomy?principal=${prin_q}"
                    $m = { ..$m, taxonomy_status: Loading }
                    $cmds = $cmds.append(Ui.fetch_text("taxonomy", url))
                }
                _ => {}
            }
        }

        match schema_sla_source_field($m.schema) {
            Ok(src_key) => {
                raw_scope = PorticoWorkflow.get_entry($m.form_state, src_key)
                ids = extract_scope_ids(raw_scope)
                if !ids.domain_id.is_empty() {
                    next_key = "${ids.domain_id}|${ids.sub_domain_id}"
                    if next_key != $m.sla_scope_key {
                        dom_q = Js.encode_uri(ids.domain_id)
                        sub_q = Js.encode_uri(ids.sub_domain_id)
                        url =
                            if ids.sub_domain_id.is_empty() {
                                "${$m.api_base}/api/forms/options/sla-scope?domain_id=${dom_q}&principal=${prin_q}"
                            } else {
                                "${$m.api_base}/api/forms/options/sla-scope?domain_id=${dom_q}&sub_domain_id=${sub_q}&principal=${prin_q}"
                            }
                        $m = {
                            ..$m,
                            sla_scope_key: next_key,
                            sla_scope_status: Loading,
                            sla_scope_items: [],
                        }
                        $cmds = $cmds.append(Ui.fetch_text("sla:${next_key}", url))
                    }
                } else if !$m.sla_scope_key.is_empty() {
                    $m = {
                        ..$m,
                        sla_scope_key: "",
                        sla_scope_status: Idle,
                        sla_scope_items: [],
                    }
                }
            }
            Err(None) => {}
        }

        if schema_has_entity_ref_field($m.schema) {
            match $m.entities_status {
                Idle => {
                    url = "${$m.api_base}/api/forms/options/entities?principal=${prin_q}"
                    $m = { ..$m, entities_status: Loading }
                    $cmds = $cmds.append(Ui.fetch_text("entities", url))
                }
                _ => {}
            }
        }

        match schema_target_binding_info($m.schema) {
            Ok(info) => {
                parent_id = PorticoWorkflow.get_entry($m.form_state, info.parent_field).trim()
                if !parent_id.is_empty() {
                    next_key = "${parent_id}|${info.kinds_csv}"
                    if next_key != $m.schema_target_key {
                        ent_q = Js.encode_uri(parent_id)
                        kinds_q = Js.encode_uri(info.kinds_csv)
                        url =
                            if info.kinds_csv.is_empty() {
                                "${$m.api_base}/api/forms/options/schema-targets?entity_id=${ent_q}&principal=${prin_q}"
                            } else {
                                "${$m.api_base}/api/forms/options/schema-targets?entity_id=${ent_q}&kinds=${kinds_q}&principal=${prin_q}"
                            }
                        $m = {
                            ..$m,
                            schema_target_key: next_key,
                            schema_target_status: Loading,
                            schema_targets: [],
                        }
                        $cmds = $cmds.append(Ui.fetch_text("schema:${next_key}", url))
                    }
                } else if !$m.schema_target_key.is_empty() {
                    $m = {
                        ..$m,
                        schema_target_key: "",
                        schema_target_status: Idle,
                        schema_targets: [],
                    }
                }
            }
            Err(None) => {}
        }

        if schema_has_slice_field($m.schema) {
            match $m.slices_status {
                Idle => {
                    url = "${$m.api_base}/api/forms/options/slices?principal=${prin_q}"
                    $m = { ..$m, slices_status: Loading }
                    $cmds = $cmds.append(Ui.fetch_text("slices", url))
                }
                _ => {}
            }
        }

        if schema_has_delegation_field($m.schema) {
            match $m.delegations_status {
                Idle => {
                    url = "${$m.api_base}/api/forms/options/delegations?principal=${prin_q}"
                    $m = { ..$m, delegations_status: Loading }
                    $cmds = $cmds.append(Ui.fetch_text("delegations", url))
                }
                _ => {}
            }
        }

        match schema_sla_target_parent_field($m.schema) {
            Ok(pfield) => {
                tid = PorticoWorkflow.get_entry($m.form_state, pfield).trim()
                if !tid.is_empty() and tid != $m.contract_slas_key {
                    url = "${$m.api_base}/api/forms/options/slas?target_id=${Js.encode_uri(tid)}&principal=${prin_q}"
                    $m = {
                        ..$m,
                        contract_slas_key: tid,
                        contract_slas_status: Loading,
                        contract_slas: [],
                    }
                    $cmds = $cmds.append(Ui.fetch_text("slas:${tid}", url))
                }
            }
            Err(None) => {}
        }

        ($m, $cmds)
    }

    initial_expanded_for_state : Try(PorticoWorkflow.FormSchema, Str), PorticoWorkflow.FormState(PorticoWorkflow.Dirty) -> List(Str)
    initial_expanded_for_state = |schema_res, st| match schema_res {
        Err(_) => []
        Ok(sc) =>
            sc.fields
            |> List.fold(
                [],
                |acc, f| match f.kind {
                    TaxonomyScope(_) => {
                        ids = extract_scope_ids(PorticoWorkflow.get_entry(st, PorticoWorkflow.field_key_str(f.key)))
                        if ids.domain_id.is_empty() or (acc |> List.any(|x| x == ids.domain_id)) {
                            acc
                        } else {
                            acc.append(ids.domain_id)
                        }
                    }
                    _ => acc
                },
            )
    }

    init : List(Ui.AttrEntry) -> (Model, List(Ui.Cmd(Msg)))
    init = |attrs| {
        api_base = Ui.get_attr(attrs, "api-base")
        mode = normalize_mode(Ui.get_attr(attrs, "mode"))
        def_id = Ui.get_attr(attrs, "def-id")
        task_id = Ui.get_attr(attrs, "task-id")
        submit_url = Ui.get_attr(attrs, "submit-url")
        success_event = Ui.get_attr(attrs, "success-event")
        submit_label = Ui.get_attr(attrs, "submit-label")
        principal = Ui.get_attr(attrs, "principal")
        task_kind = Ui.get_attr(attrs, "task-kind")
        schema_json = Ui.get_attr(attrs, "schema-json")
        initial_values_json = Ui.get_attr(attrs, "initial-values-json")
        actions_json = Ui.get_attr(attrs, "actions-json")
        read_only = parse_read_only(Ui.get_attr(attrs, "read-only"))
        (schema, form_state) = rebuild_form(schema_json, initial_values_json)
        actions = PorticoWorkflow.decode_actions_json(actions_json)
        expanded_domains = initial_expanded_for_state(schema, form_state)
        base_model = {
            api_base,
            mode,
            def_id,
            task_id,
            submit_url,
            success_event,
            submit_label,
            principal,
            task_kind,
            schema_json,
            initial_values_json,
            actions_json,
            read_only,
            schema,
            form_state,
            actions,
            submitting: False,
            submitted_outcome: "",
            notice: "",
            submit_error: "",
            taxonomy_status: Idle,
            taxonomy_domains: [],
            taxonomy_search: "",
            expanded_domains,
            sla_scope_key: "",
            sla_scope_status: Idle,
            sla_scope_items: [],
            entities_status: Idle,
            entities: [],
            entity_searches: [],
            schema_target_key: "",
            schema_target_status: Idle,
            schema_targets: [],
            schema_target_search: "",
            slices_status: Idle,
            slices: [],
            delegations_status: Idle,
            delegations: [],
            action_options: [],
            contract_slas_key: "",
            contract_slas_status: Idle,
            contract_slas: [],
        }
        ensure_hydrations(base_model)
    }

    toggle_csv_value : Str, Str -> Str
    toggle_csv_value = |current_csv, opt_val| {
        items =
            current_csv.split_on(",")
            |> List.map(|s| s.trim())
            |> List.keep_if(|s| !s.is_empty())
        has_it = items |> List.any(|v| v == opt_val)
        next =
            if has_it {
                items |> List.drop_if(|v| v == opt_val)
            } else {
                items.append(opt_val)
            }
        next |> Str.join_with(",")
    }

    default_dims_for_asset : List(SlaScopeItemOpt), Str -> List(Str)
    default_dims_for_asset = |items, aid| {
        var $found = []
        for it in items {
            if it.asset_id == aid {
                $found = it.sla_dimensions |> List.map(|d| d.key)
                break
            }
        }
        if $found.is_empty() { ["freshness", "completeness"] } else { $found }
    }

    update : Model, Msg -> (Model, List(Ui.Cmd(Msg)))
    update = |model, msg| match msg {
        AttrChanged("api-base", v) => ({ ..model, api_base: v }, [])
        AttrChanged("mode", v) => ({ ..model, mode: normalize_mode(v), submit_error: "", notice: "" }, [])
        AttrChanged("def-id", v) => ({ ..model, def_id: v, submitted_outcome: "", notice: "", submit_error: "" }, [])
        AttrChanged("task-id", v) => ({ ..model, task_id: v, submitted_outcome: "", notice: "", submit_error: "" }, [])
        AttrChanged("submit-url", v) => ({ ..model, submit_url: v, submitted_outcome: "", notice: "", submit_error: "" }, [])
        AttrChanged("success-event", v) => ({ ..model, success_event: v }, [])
        AttrChanged("submit-label", v) => ({ ..model, submit_label: v }, [])
        AttrChanged("principal", v) => ({ ..model, principal: v }, [])
        AttrChanged("task-kind", v) => ({ ..model, task_kind: v }, [])
        AttrChanged("read-only", v) => ({ ..model, read_only: parse_read_only(v) }, [])

        AttrChanged("schema-json", v) => {
            (schema, form_state) = rebuild_form(v, model.initial_values_json)
            expanded = initial_expanded_for_state(schema, form_state)
            ensure_hydrations({
                ..model,
                schema_json: v,
                schema,
                form_state,
                expanded_domains: expanded,
                submit_error: "",
                notice: "",
            })
        }

        AttrChanged("initial-values-json", v) => {
            (schema, form_state) = rebuild_form(model.schema_json, v)
            expanded = initial_expanded_for_state(schema, form_state)
            ensure_hydrations({
                ..model,
                initial_values_json: v,
                schema,
                form_state,
                expanded_domains: expanded,
                submit_error: "",
            })
        }

        AttrChanged("actions-json", v) => (
            { ..model, actions_json: v, actions: PorticoWorkflow.decode_actions_json(v) },
            [],
        )

        AttrChanged(_, _) => (model, [])

        FieldChanged(key, next_val) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, key, next_val)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        ToggleMultiOption(key, opt_val) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                cur = PorticoWorkflow.get_entry(model.form_state, key)
                next_csv = toggle_csv_value(cur, opt_val)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, key, next_csv)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        TaxonomySearchChanged(q) => ({ ..model, taxonomy_search: q }, [])

        ToggleDomainExpand(dom_id) => {
            has_it = model.expanded_domains |> List.any(|x| x == dom_id)
            next_exp =
                if has_it {
                    model.expanded_domains |> List.drop_if(|x| x == dom_id)
                } else {
                    model.expanded_domains.append(dom_id)
                }
            ({ ..model, expanded_domains: next_exp }, [])
        }

        SelectTaxonomyScope(field_key, wire_val, label) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                full_val =
                    if wire_val.trim().is_empty() {
                        ""
                    } else if label.trim().is_empty() {
                        wire_val.trim()
                    } else {
                        "${wire_val.trim()}::${label.trim()}"
                    }
                st1 = PorticoWorkflow.set_entry_str(model.form_state, field_key, full_val)
                st2 = clear_dependent_sla_fields(model.schema, field_key, st1)
                ids = extract_scope_ids(full_val)
                next_exp =
                    if ids.domain_id.is_empty() or (model.expanded_domains |> List.any(|x| x == ids.domain_id)) {
                        model.expanded_domains
                    } else {
                        model.expanded_domains.append(ids.domain_id)
                    }
                ensure_hydrations({
                    ..model,
                    form_state: st2,
                    expanded_domains: next_exp,
                    submit_error: "",
                })
            }

        SelectPeriodYear(field_key, year_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                cur_parts = parse_period_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                next_val = "${year_str.trim()}-${cur_parts.quarter}"
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, next_val)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SelectPeriodQuarter(field_key, q_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                cur_parts = parse_period_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                next_val = "${cur_parts.year}-${q_str.trim()}"
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, next_val)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        ToggleSlaAsset(field_key, asset_kind, asset_id) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                parsed = parse_sla_wire_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                exists = parsed.entries |> List.any(|e| e.asset_id == asset_id)
                next_entries =
                    if exists {
                        parsed.entries |> List.drop_if(|e| e.asset_id == asset_id)
                    } else {
                        dims = default_dims_for_asset(model.sla_scope_items, asset_id)
                        parsed.entries.append({ asset_kind, asset_id, dims })
                    }
                encoded = encode_sla_wire_parts(next_entries, parsed.notes)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, encoded)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        ToggleSlaDimension(field_key, asset_kind, asset_id, dim_key) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                parsed = parse_sla_wire_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                exists = parsed.entries |> List.any(|e| e.asset_id == asset_id)
                next_entries =
                    if exists {
                        parsed.entries
                        |> List.fold(
                            [],
                            |acc, e|
                                if e.asset_id != asset_id {
                                    acc.append(e)
                                } else {
                                    has_dim = e.dims |> List.any(|d| d == dim_key)
                                    next_dims =
                                        if has_dim {
                                            e.dims |> List.drop_if(|d| d == dim_key)
                                        } else {
                                            e.dims.append(dim_key)
                                        }
                                    if next_dims.is_empty() {
                                        acc
                                    } else {
                                        acc.append({ ..e, dims: next_dims })
                                    }
                                },
                        )
                    } else {
                        parsed.entries.append({ asset_kind, asset_id, dims: [dim_key] })
                    }
                encoded = encode_sla_wire_parts(next_entries, parsed.notes)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, encoded)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SlaSelectAll(field_key) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                parsed = parse_sla_wire_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                all_entries =
                    model.sla_scope_items
                    |> List.map(|it| {
                        asset_kind: it.asset_kind,
                        asset_id: it.asset_id,
                        dims: it.sla_dimensions |> List.map(|d| d.key),
                    })
                encoded = encode_sla_wire_parts(all_entries, parsed.notes)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, encoded)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SlaSelectWatch(field_key) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                parsed = parse_sla_wire_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                watch_entries =
                    model.sla_scope_items
                    |> List.fold(
                        [],
                        |acc, it| {
                            watch_dims =
                                it.sla_dimensions
                                |> List.keep_if(|d| d.status == "watch")
                                |> List.map(|d| d.key)
                            if !watch_dims.is_empty() {
                                acc.append({ asset_kind: it.asset_kind, asset_id: it.asset_id, dims: watch_dims })
                            } else if it.status == "watch" {
                                acc.append({
                                    asset_kind: it.asset_kind,
                                    asset_id: it.asset_id,
                                    dims: it.sla_dimensions |> List.map(|d| d.key),
                                })
                            } else {
                                acc
                            }
                        },
                    )
                encoded = encode_sla_wire_parts(watch_entries, parsed.notes)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, encoded)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SlaClearAll(field_key) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, "")
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SlaNotesChanged(field_key, notes_val) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                parsed = parse_sla_wire_parts(PorticoWorkflow.get_entry(model.form_state, field_key))
                encoded = encode_sla_wire_parts(parsed.entries, notes_val)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, encoded)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        EntitySearchChanged(field_key, q) => (
            { ..model, entity_searches: set_entity_search(model.entity_searches, field_key, q) },
            [],
        )

        SelectEntityRef(field_key, entity_id) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                st1 = PorticoWorkflow.set_entry_str(model.form_state, field_key, entity_id.trim())
                st2 = clear_dependent_schema_targets(model.schema, field_key, st1)
                ensure_hydrations({ ..model, form_state: st2, schema_target_search: "", submit_error: "" })
            }

        SchemaTargetSearchChanged(q) => ({ ..model, schema_target_search: q }, [])

        SelectSchemaTarget(field_key, target_id) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, target_id.trim())
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SelectClassification(field_key, tier_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, tier_str.trim())
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SelectMeasurePreset(field_key, val_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, val_str.trim())
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SlaTargetChanged(field_key, val_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                st1 = PorticoWorkflow.set_entry_str(model.form_state, field_key, val_str)
                st2 = sync_sla_weakened_flags(model.schema, st1)
                ({ ..model, form_state: st2, submit_error: "" }, [])
            }

        BumpSemVer(field_key, part) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                cur = PorticoWorkflow.get_entry(model.form_state, field_key)
                next_v = match FormTypes.parse_semver(cur) {
                    Ok(v) => FormTypes.format_semver(FormTypes.bump_semver(v, part))
                    Err(_) =>
                        if part == "major" {
                            "2.0.0"
                        } else if part == "minor" {
                            "1.1.0"
                        } else if part == "rc" {
                            "1.0.0-rc1"
                        } else {
                            "1.0.1"
                        }
                }
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, next_v)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SelectPartition(field_key, part_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, part_str)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SelectSlice(field_key, slice_str) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, slice_str)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        SelectDelegation(field_key, primary_val, linked_field, linked_val) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                st1 = PorticoWorkflow.set_entry_str(model.form_state, field_key, primary_val)
                st2 =
                    if linked_field.is_empty() or linked_val.is_empty() {
                        st1
                    } else {
                        PorticoWorkflow.set_entry_str(st1, linked_field, linked_val)
                    }
                ({ ..model, form_state: st2, submit_error: "" }, [])
            }

        ToggleActionScope(field_key, act_name) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                cur = PorticoWorkflow.get_entry(model.form_state, field_key)
                next_csv = toggle_csv_value(cur, act_name)
                next_state = PorticoWorkflow.set_entry_str(model.form_state, field_key, next_csv)
                ({ ..model, form_state: next_state, submit_error: "" }, [])
            }

        FetchOk(tag, body) =>
            if tag == "taxonomy" {
                match decode_taxonomy_options_json(body) {
                    Ok(doms) => ({ ..model, taxonomy_status: Loaded, taxonomy_domains: doms }, [])
                    Err(e) => ({ ..model, taxonomy_status: Failed(e) }, [])
                }
            } else if tag == "entities" {
                match decode_entities_options_json(body) {
                    Ok(items) => ({ ..model, entities_status: Loaded, entities: items }, [])
                    Err(e) => ({ ..model, entities_status: Failed(e) }, [])
                }
            } else if tag == "slices" {
                match decode_slices_options_json(body) {
                    Ok(items) => ({ ..model, slices_status: Loaded, slices: items }, [])
                    Err(e) => ({ ..model, slices_status: Failed(e) }, [])
                }
            } else if tag == "delegations" {
                match decode_delegations_options_json(body) {
                    Ok(res) => ({ ..model, delegations_status: Loaded, delegations: res.delegations, action_options: res.actions }, [])
                    Err(e) => ({ ..model, delegations_status: Failed(e) }, [])
                }
            } else if tag.starts_with("slas:") {
                req_key = tag.drop_prefix("slas:")
                if req_key != model.contract_slas_key {
                    (model, [])
                } else {
                    match decode_contract_slas_json(body) {
                        Ok(items) => ({ ..model, contract_slas_status: Loaded, contract_slas: items }, [])
                        Err(e) => ({ ..model, contract_slas_status: Failed(e) }, [])
                    }
                }
            } else if tag.starts_with("sla:") {
                req_key = tag.drop_prefix("sla:")
                if req_key != model.sla_scope_key {
                    (model, [])
                } else {
                    match decode_sla_scope_options_json(body) {
                        Ok(items) => ({ ..model, sla_scope_status: Loaded, sla_scope_items: items }, [])
                        Err(e) => ({ ..model, sla_scope_status: Failed(e) }, [])
                    }
                }
            } else if tag.starts_with("schema:") {
                req_key = tag.drop_prefix("schema:")
                if req_key != model.schema_target_key {
                    (model, [])
                } else {
                    match decode_schema_targets_options_json(body) {
                        Ok(items) => ({ ..model, schema_target_status: Loaded, schema_targets: items }, [])
                        Err(e) => ({ ..model, schema_target_status: Failed(e) }, [])
                    }
                }
            } else {
                (model, [])
            }

        FetchErr(tag, err_msg) =>
            if tag == "taxonomy" {
                ({ ..model, taxonomy_status: Failed(err_msg) }, [])
            } else if tag == "entities" {
                ({ ..model, entities_status: Failed(err_msg) }, [])
            } else if tag == "slices" {
                ({ ..model, slices_status: Failed(err_msg) }, [])
            } else if tag == "delegations" {
                ({ ..model, delegations_status: Failed(err_msg) }, [])
            } else if tag.starts_with("slas:") {
                req_key = tag.drop_prefix("slas:")
                if req_key == model.contract_slas_key {
                    ({ ..model, contract_slas_status: Failed(err_msg) }, [])
                } else {
                    (model, [])
                }
            } else if tag.starts_with("sla:") {
                req_key = tag.drop_prefix("sla:")
                if req_key == model.sla_scope_key {
                    ({ ..model, sla_scope_status: Failed(err_msg) }, [])
                } else {
                    (model, [])
                }
            } else if tag.starts_with("schema:") {
                req_key = tag.drop_prefix("schema:")
                if req_key == model.schema_target_key {
                    ({ ..model, schema_target_status: Failed(err_msg) }, [])
                } else {
                    (model, [])
                }
            } else {
                (model, [])
            }

        ClickAction(outcome) =>
            if model.read_only or model.submitting {
                (model, [])
            } else {
                match model.schema {
                    Err(schema_err) => (
                        { ..model, submit_error: schema_err, notice: "" },
                        [],
                    )
                    Ok(schema) =>
                        if model.mode == "start" {
                            if model.def_id.trim().is_empty() {
                                ({ ..model, submit_error: "Missing workflow definition id (def-id)", notice: "" }, [])
                            } else {
                                match PorticoWorkflow.parse_form(schema, model.form_state) {
                                    Err(dirty_with_errors) => (
                                        {
                                            ..model,
                                            form_state: dirty_with_errors,
                                            submit_error: "Please fix the highlighted validation errors before starting the workflow.",
                                            notice: "",
                                        },
                                        [],
                                    )
                                    Ok(validated) => {
                                        payload_json = PorticoWorkflow.to_start_payload_json(model.def_id.trim(), validated)
                                        prin_s = Js.encode_uri(model.principal)
                                        url = "${model.api_base}/api/workflows/instances?principal=${prin_s}"
                                        (
                                            {
                                                ..model,
                                                form_state: PorticoWorkflow.to_dirty(validated),
                                                submitting: True,
                                                submit_error: "",
                                                notice: "Starting workflow…",
                                            },
                                            [
                                                Ui.effect(|dispatch| {
                                                    _ = PorticoPortal.post_json(
                                                        url,
                                                        payload_json,
                                                        |ok_body| dispatch(SubmitOk("start", ok_body)),
                                                        |err_msg| dispatch(SubmitErr(err_msg)),
                                                    )
                                                    {}
                                                }),
                                            ],
                                        )
                                    }
                                }
                            }
                        } else if model.mode == "endpoint" {
                            raw_url = model.submit_url.trim()
                            if raw_url.is_empty() {
                                ({ ..model, submit_error: "Missing form submission endpoint (submit-url)", notice: "" }, [])
                            } else {
                                match PorticoWorkflow.parse_form(schema, model.form_state) {
                                    Err(dirty_with_errors) => (
                                        {
                                            ..model,
                                            form_state: dirty_with_errors,
                                            submit_error: "Please fix the highlighted validation errors before submitting.",
                                            notice: "",
                                        },
                                        [],
                                    )
                                    Ok(validated) => {
                                        payload_json = PorticoWorkflow.encode_values_object(validated)
                                        prin_s = Js.encode_uri(model.principal)
                                        url =
                                            if raw_url.contains("principal=") or model.principal.trim().is_empty() {
                                                "${model.api_base}${raw_url}"
                                            } else if raw_url.contains("?") {
                                                "${model.api_base}${raw_url}&principal=${prin_s}"
                                            } else {
                                                "${model.api_base}${raw_url}?principal=${prin_s}"
                                            }
                                        (
                                            {
                                                ..model,
                                                form_state: PorticoWorkflow.to_dirty(validated),
                                                submitting: True,
                                                submit_error: "",
                                                notice: "Submitting…",
                                            },
                                            [
                                                Ui.effect(|dispatch| {
                                                    _ = PorticoPortal.post_json(
                                                        url,
                                                        payload_json,
                                                        |ok_body| dispatch(SubmitOk(outcome, ok_body)),
                                                        |err_msg| dispatch(SubmitErr(err_msg)),
                                                    )
                                                    {}
                                                }),
                                            ],
                                        )
                                    }
                                }
                            }
                        } else if model.mode == "preview" {
                            match PorticoWorkflow.parse_form(schema, model.form_state) {
                                Err(dirty_with_errors) => (
                                    {
                                        ..model,
                                        form_state: dirty_with_errors,
                                        submit_error: "Validation failed — fix the highlighted fields to inspect the canonical ADT JSON payload.",
                                        notice: "",
                                    },
                                    [],
                                )
                                Ok(validated) => {
                                    payload_json = PorticoWorkflow.encode_values_object(validated)
                                    evt_name =
                                        if model.success_event.trim().is_empty() {
                                            "portico.event.v1.form_preview_validated"
                                        } else {
                                            model.success_event.trim()
                                        }
                                    (
                                        {
                                            ..model,
                                            form_state: PorticoWorkflow.to_dirty(validated),
                                            submitting: False,
                                            submitted_outcome: "preview",
                                            submit_error: "",
                                            notice: "Valid! Canonical ADT payload emitted (dry-run).",
                                        },
                                        [Ui.dispatch_event(evt_name, payload_json, True)],
                                    )
                                }
                            }
                        } else {
                            match PorticoWorkflow.parse_task_id(model.task_id) {
                                Err(tid_err) => (
                                    { ..model, submit_error: tid_err, notice: "" },
                                    [],
                                )
                                Ok(valid_tid) => match PorticoWorkflow.parse_form(schema, model.form_state) {
                                    Err(dirty_with_errors) => (
                                        {
                                            ..model,
                                            form_state: dirty_with_errors,
                                            submit_error: "Please fix the highlighted validation errors before submitting.",
                                            notice: "",
                                        },
                                        [],
                                    )
                                    Ok(validated) => {
                                        payload_json = PorticoWorkflow.to_submit_payload_json(outcome, validated)
                                        tid_s = Js.encode_uri(PorticoWorkflow.task_id_str(valid_tid))
                                        prin_s = Js.encode_uri(model.principal)
                                        url = "${model.api_base}/api/workflows/tasks/${tid_s}/submit?principal=${prin_s}"
                                        (
                                            {
                                                ..model,
                                                form_state: PorticoWorkflow.to_dirty(validated),
                                                submitting: True,
                                                submit_error: "",
                                                notice: "Submitting '${outcome}'…",
                                            },
                                            [
                                                Ui.effect(|dispatch| {
                                                    _ = PorticoPortal.post_json(
                                                        url,
                                                        payload_json,
                                                        |ok_body| dispatch(SubmitOk(outcome, ok_body)),
                                                        |err_msg| dispatch(SubmitErr(err_msg)),
                                                    )
                                                    {}
                                                }),
                                            ],
                                        )
                                    }
                                }
                            }
                        }
                }
            }

        SubmitOk(outcome, raw_body) =>
            if model.mode == "start" {
                fallback_msg = "Started workflow ${model.def_id}"
                es = PorticoWorkflow.json_object_entries(raw_body)
                parsed_inst = PorticoWorkflow.obj_str(es, "instance_id")
                parsed_msg = PorticoWorkflow.obj_str(es, "message")
                msg_text =
                    if !parsed_msg.is_empty() {
                        parsed_msg
                    } else {
                        match JsJson.parse(raw_body) {
                            Ok(doc) => match JsJson.get_str(doc, "message") {
                                Ok(m) => if m.is_empty() { fallback_msg } else { m }
                                Err(_) => fallback_msg
                            }
                            Err(_) => fallback_msg
                        }
                    }
                inst_id =
                    if !parsed_inst.is_empty() {
                        parsed_inst
                    } else {
                        match JsJson.parse(raw_body) {
                            Ok(doc) => JsJson.get_str(doc, "instance_id") |> Try.ok_or("")
                            Err(_) => ""
                        }
                    }
                detail = "{\"def_id\":\"${PorticoWorkflow.escape_json_str(model.def_id)}\",\"instance_id\":\"${PorticoWorkflow.escape_json_str(inst_id)}\",\"principal\":\"${PorticoWorkflow.escape_json_str(model.principal)}\",\"message\":\"${PorticoWorkflow.escape_json_str(msg_text)}\"}"
                (
                    {
                        ..model,
                        submitting: False,
                        submitted_outcome: "started",
                        submit_error: "",
                        notice: msg_text,
                    },
                    [Ui.dispatch_event("portico.event.v1.workflow_started", detail, True)],
                )
            } else if model.mode == "endpoint" {
                fallback_msg = "Submitted successfully"
                es = PorticoWorkflow.json_object_entries(raw_body)
                parsed_msg = PorticoWorkflow.obj_str(es, "message")
                msg_text =
                    if !parsed_msg.is_empty() {
                        parsed_msg
                    } else {
                        match JsJson.parse(raw_body) {
                            Ok(doc) => match JsJson.get_str(doc, "message") {
                                Ok(m) => if m.is_empty() { fallback_msg } else { m }
                                Err(_) => fallback_msg
                            }
                            Err(_) => fallback_msg
                        }
                    }
                evt_name =
                    if model.success_event.trim().is_empty() {
                        "portico.event.v1.form_submitted"
                    } else {
                        model.success_event.trim()
                    }
                detail =
                    if raw_body.trim().starts_with("{") {
                        raw_body.trim()
                    } else {
                        "{\"ok\":true,\"message\":\"${PorticoWorkflow.escape_json_str(msg_text)}\"}"
                    }
                (
                    {
                        ..model,
                        submitting: False,
                        submitted_outcome: outcome,
                        submit_error: "",
                        notice: msg_text,
                    },
                    [Ui.dispatch_event(evt_name, detail, True)],
                )
            } else {
                fallback_msg = "Workflow task ${model.task_id} submitted (${outcome})"
                es = PorticoWorkflow.json_object_entries(raw_body)
                parsed_msg = PorticoWorkflow.obj_str(es, "message")
                msg_text =
                    if !parsed_msg.is_empty() {
                        parsed_msg
                    } else {
                        match JsJson.parse(raw_body) {
                            Ok(doc) => match JsJson.get_str(doc, "message") {
                                Ok(m) => if m.is_empty() { fallback_msg } else { m }
                                Err(_) => fallback_msg
                            }
                            Err(_) => fallback_msg
                        }
                    }
                detail = "{\"task_id\":\"${PorticoWorkflow.escape_json_str(model.task_id)}\",\"outcome\":\"${PorticoWorkflow.escape_json_str(outcome)}\",\"principal\":\"${PorticoWorkflow.escape_json_str(model.principal)}\",\"message\":\"${PorticoWorkflow.escape_json_str(msg_text)}\"}"
                (
                    {
                        ..model,
                        submitting: False,
                        submitted_outcome: outcome,
                        submit_error: "",
                        notice: msg_text,
                    },
                    [Ui.dispatch_event("portico.event.v1.workflow_task_submitted", detail, True)],
                )
            }

        SubmitErr(err_txt) => (
            {
                ..model,
                submitting: False,
                submit_error: "Submission failed: ${err_txt}",
                notice: "",
            },
            [],
        )

        WindowEvent(_, _) => (model, [])
    }

    subscriptions : Model -> List(Ui.Sub)
    subscriptions = |_| []

    # --- View Helpers ---

    render_field_error : PorticoWorkflow.FormState(PorticoWorkflow.Dirty), Str -> Html.VNode(Msg)
    render_field_error = |form_state, key_s| match PorticoWorkflow.field_error(form_state, key_s) {
        Ok(msg) => Html.div(
            [
                Attr.class("portico-denied-note"),
                Attr.role("alert"),
                Attr.data("field-error", key_s),
            ],
            [Html.text(msg)],
        )
        Err(_) => Html.none({})
    }

    render_field_label : Model, PorticoWorkflow.FormFieldSpec -> Html.VNode(Msg)
    render_field_label = |model, field| {
        key_s = PorticoWorkflow.field_key_str(field.key)
        req_badge =
            if field.required {
                Html.span([Attr.class("pill pill-warning")], [Html.text("Required")])
            } else {
                Html.none({})
            }
        type_badge =
            match field.kind {
                Text(_) =>
                    if model.read_only {
                        Html.span([Attr.class("pill")], [Html.text("Read-Only")])
                    } else {
                        Html.span(
                            [Attr.class("portico-wf-edit-badge"), Attr.data("editable-indicator", key_s)],
                            [Html.text("✎ Editable")],
                        )
                    }
                TaxonomyScope(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("TaxonomyScope")])
                CertificationPeriod(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("CertificationPeriod")])
                SlaScope(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("CertificationScope")])
                EntityRef(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("AssetRef")])
                SchemaTarget(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("SchemaTarget")])
                Classification(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("DataClassification")])
                BoundedMeasure(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("BoundedMeasure")])
                SlaTarget(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("SlaTarget")])
                SemVer(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("SemVer")])
                PartitionKey(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("PartitionKey")])
                SliceRef => Html.span([Attr.class("pill pill-info mono")], [Html.text("SliceRef")])
                DelegationRef(_) => Html.span([Attr.class("pill pill-info mono")], [Html.text("DelegationRef")])
                ActionScopes => Html.span([Attr.class("pill pill-info mono")], [Html.text("ActionScopes")])
                _ => Html.none({})
            }
        help_node =
            if field.help_text.is_empty() {
                Html.none({})
            } else {
                Html.small(
                    [Attr.id("wf-help-${key_s}"), Attr.class("portico-wf-help")],
                    [Html.text(field.help_text)],
                )
            }
        Html.div([Attr.class("w-stack")], [
            Html.div([Attr.class("portico-wf-field-head")], [
                Html.div([Attr.class("portico-wf-field-label-group")], [
                    Html.label([Attr.attr("for", "wf-${key_s}")], [
                        Html.strong([], [Html.text(field.label)]),
                    ]),
                    req_badge,
                ]),
                type_badge,
            ]),
            help_node,
        ])
    }

    render_taxonomy_scope_control : Model, Str, Str, FormTypes.TaxonomySelectConstraint, Bool -> Html.VNode(Msg)
    render_taxonomy_scope_control = |model, key_s, cur_val, constraint, is_disabled| {
        sel_info = split_wire_and_label(cur_val)
        sel_wire = sel_info.wire
        sel_label = if sel_info.label.is_empty() { sel_wire } else { sel_info.label }
        q_lower = PorticoWorkflow.ascii_lower(model.taxonomy_search.trim())
        allow_domain = match constraint {
            SubDomainOnly => False
            _ => True
        }
        allow_sub = match constraint {
            DomainOnly => False
            _ => True
        }

        selected_banner =
            if sel_wire.is_empty() {
                Html.div([Attr.class("portico-adt-selected-empty")], [
                    Html.text("No domain or sub-domain selected yet — pick a node from the hierarchy below."),
                ])
            } else {
                Html.div([Attr.class("portico-adt-selected-bar"), Attr.data("taxonomy-selected", sel_wire)], [
                    Html.span([Attr.class("pill pill-primary")], [Html.text("Selected")]),
                    Html.strong([], [Html.text(sel_label)]),
                    Html.span([Attr.class("mono text-muted")], [Html.text(sel_wire)]),
                ])
            }

        tree_body = match model.taxonomy_status {
            Loading | Idle => Html.div([Attr.class("portico-adt-loading")], [Html.text("Loading enterprise domain taxonomy…")])
            Failed(e) => Html.div([Attr.class("portico-denied-note")], [Html.text("Unable to load domain taxonomy: ${e}")])
            Loaded => {
                dom_nodes =
                    model.taxonomy_domains
                    |> List.fold(
                        [],
                        |acc, dom| {
                            dom_matches =
                                q_lower.is_empty()
                                    or PorticoWorkflow.ascii_lower(dom.name).contains(q_lower)
                                    or PorticoWorkflow.ascii_lower(dom.code).contains(q_lower)
                                    or PorticoWorkflow.ascii_lower(dom.owners).contains(q_lower)
                            matching_subs =
                                dom.sub_domains
                                |> List.keep_if(|sd|
                                    q_lower.is_empty()
                                        or dom_matches
                                        or PorticoWorkflow.ascii_lower(sd.name).contains(q_lower)
                                        or PorticoWorkflow.ascii_lower(sd.stewards).contains(q_lower)
                                )
                            if !dom_matches and matching_subs.is_empty() {
                                acc
                            } else {
                                dom_wire = "domain:${dom.id}"
                                dom_selected = sel_wire == dom_wire
                                is_expanded =
                                    !q_lower.is_empty()
                                        or (model.expanded_domains |> List.any(|x| x == dom.id))
                                chevron = if is_expanded { "▾" } else { "▸" }
                                dom_btn_cls =
                                    if dom_selected {
                                        "portico-adt-tree-btn is-selected"
                                    } else {
                                        "portico-adt-tree-btn"
                                    }
                                sub_group =
                                    if !is_expanded or !allow_sub or matching_subs.is_empty() {
                                        Html.none({})
                                    } else {
                                        sub_items =
                                            matching_subs
                                            |> List.map(|sd| {
                                                sd_wire = "sub_domain:${dom.id}:${sd.id}"
                                                sd_label = "${dom.code} / ${sd.name}"
                                                sd_sel = sel_wire == sd_wire
                                                sd_cls = if sd_sel { "portico-adt-tree-sub-btn is-selected" } else { "portico-adt-tree-sub-btn" }
                                                tone_cls =
                                                    if sd.tone == "critical" {
                                                        "pill pill-danger"
                                                    } else if sd.tone == "watch" {
                                                        "pill pill-warning"
                                                    } else {
                                                        "pill pill-success"
                                                    }
                                                Html.button(
                                                    [
                                                        Attr.type_("button"),
                                                        Attr.role("treeitem"),
                                                        Attr.attr("aria-selected", if sd_sel { "true" } else { "false" }),
                                                        Attr.class(sd_cls),
                                                        Attr.disabled(is_disabled),
                                                        Attr.data("taxonomy-option", sd_wire),
                                                        Attr.on_click(SelectTaxonomyScope(key_s, sd_wire, sd_label)),
                                                    ],
                                                    [
                                                        Html.span([Attr.class("portico-adt-tree-sub-title")], [Html.text(sd.name)]),
                                                        Html.span([Attr.class("portico-adt-tree-meta")], [
                                                            Html.span([Attr.class("text-muted")], [Html.text("Steward: ${sd.stewards}")]),
                                                            Html.span([Attr.class("pill")], [Html.text("${sd.asset_count.to_str()} assets")]),
                                                            Html.span([Attr.class(tone_cls)], [Html.text("${sd.dq_pct.to_str()}% DQ")]),
                                                        ]),
                                                    ],
                                                )
                                            })
                                        Html.div([Attr.class("portico-adt-tree-children"), Attr.role("group")], sub_items)
                                    }

                                acc.append(
                                    Html.div([Attr.class("portico-adt-tree-branch"), Attr.data("taxonomy-domain", dom.id)], [
                                        Html.div([Attr.class("portico-adt-tree-row")], [
                                            Html.button(
                                                [
                                                    Attr.type_("button"),
                                                    Attr.class("portico-adt-tree-toggle"),
                                                    Attr.aria_label("Toggle ${dom.name} sub-domains"),
                                                    Attr.attr("aria-expanded", if is_expanded { "true" } else { "false" }),
                                                    Attr.disabled(!allow_sub or dom.sub_domains.is_empty()),
                                                    Attr.data("toggle-domain", dom.id),
                                                    Attr.on_click(ToggleDomainExpand(dom.id)),
                                                ],
                                                [Html.text(chevron)],
                                            ),
                                            Html.button(
                                                [
                                                    Attr.type_("button"),
                                                    Attr.role("treeitem"),
                                                    Attr.attr("aria-selected", if dom_selected { "true" } else { "false" }),
                                                    Attr.class(dom_btn_cls),
                                                    Attr.disabled(is_disabled or !allow_domain),
                                                    Attr.data("taxonomy-option", dom_wire),
                                                    Attr.on_click(SelectTaxonomyScope(key_s, dom_wire, dom.name)),
                                                ],
                                                [
                                                    Html.span([Attr.class("portico-adt-tree-main")], [
                                                        Html.span([Attr.class("pill pill-accent mono")], [Html.text(dom.code)]),
                                                        Html.strong([], [Html.text(dom.name)]),
                                                    ]),
                                                    Html.span([Attr.class("portico-adt-tree-meta")], [
                                                        Html.span([Attr.class("text-muted")], [Html.text("Owner: ${dom.owners}")]),
                                                        Html.span([Attr.class("pill")], [Html.text("${dom.asset_count.to_str()} assets")]),
                                                        Html.span([Attr.class("pill")], [Html.text("${dom.sub_domains.len().to_str()} sub-domains")]),
                                                    ]),
                                                ],
                                            ),
                                        ]),
                                        sub_group,
                                    ])
                                )
                            }
                        },
                    )
                if dom_nodes.is_empty() {
                    Html.div([Attr.class("portico-adt-selected-empty")], [Html.text("No matching domains or sub-domains.")])
                } else {
                    Html.div([Attr.class("portico-adt-tree"), Attr.role("tree"), Attr.aria_label("Domain and Sub-Domain hierarchy")], dom_nodes)
                }
            }
        }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "taxonomy_scope"),
                Attr.data("field-key", key_s),
            ],
            [
                selected_banner,
                Html.input(
                    [
                        Attr.id("wf-${key_s}"),
                        Attr.type_("search"),
                        Attr.class("portico-wf-control portico-adt-search"),
                        Attr.placeholder("Filter domains, codes, owners, or sub-domains…"),
                        Attr.value(model.taxonomy_search),
                        Attr.prop_str("value", model.taxonomy_search),
                        Attr.disabled(is_disabled),
                        Attr.data("taxonomy-search", key_s),
                        Attr.on_input(|v| TaxonomySearchChanged(v)),
                    ],
                    [],
                ),
                tree_body,
            ],
        )
    }

    render_certification_period_control : Str, Str, { min_year : U16, max_year : U16, default_current : Bool }, Bool -> Html.VNode(Msg)
    render_certification_period_control = |key_s, cur_val, cfg, is_disabled| {
        parts = parse_period_parts(cur_val)
        candidate_years = [2024.U16, 2025.U16, 2026.U16, 2027.U16, 2028.U16, 2029.U16, 2030.U16]
        valid_years =
            candidate_years
            |> List.keep_if(|y| y >= cfg.min_year and y <= cfg.max_year)
        year_opts =
            valid_years
            |> List.map(|y| {
                ys = y.to_str()
                Html.option(
                    [Attr.value(ys), Attr.prop_bool("selected", parts.year == ys)],
                    [Html.text(ys)],
                )
            })

        quarters = [
            { code: "Q1", months: "Jan–Mar" },
            { code: "Q2", months: "Apr–Jun" },
            { code: "Q3", months: "Jul–Sep" },
            { code: "Q4", months: "Oct–Dec" },
        ]
        quarter_btns =
            quarters
            |> List.map(|q| {
                is_active = parts.quarter == q.code
                cls = if is_active { "portico-adt-quarter-btn is-active" } else { "portico-adt-quarter-btn" }
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.role("radio"),
                        Attr.attr("aria-checked", if is_active { "true" } else { "false" }),
                        Attr.class(cls),
                        Attr.disabled(is_disabled),
                        Attr.data("period-quarter", q.code),
                        Attr.on_click(SelectPeriodQuarter(key_s, q.code)),
                    ],
                    [
                        Html.strong([], [Html.text(q.code)]),
                        Html.small([], [Html.text(q.months)]),
                    ],
                )
            })

        preview_text =
            match FormTypes.parse_period_str("${parts.year}-${parts.quarter}") {
                Ok(p) => {
                    q_months = FormTypes.quarter_months_label(FormTypes.period_quarter(p))
                    "${FormTypes.format_period(p)} · ${q_months} ${parts.year}"
                }
                Err(_) => "${parts.year}-${parts.quarter}"
            }

        Html.div(
            [
                Attr.class("portico-adt-box portico-adt-period-box"),
                Attr.data("field-kind", "certification_period"),
                Attr.data("field-key", key_s),
            ],
            [
                Html.div([Attr.class("portico-adt-period-row")], [
                    Html.div([Attr.class("portico-adt-period-year")], [
                        Html.label([Attr.attr("for", "wf-${key_s}"), Attr.class("portico-adt-sublabel")], [
                            Html.text("Calendar Year"),
                        ]),
                        Html.select(
                            [
                                Attr.id("wf-${key_s}"),
                                Attr.class("portico-wf-control"),
                                Attr.value(parts.year),
                                Attr.prop_str("value", parts.year),
                                Attr.disabled(is_disabled),
                                Attr.data("period-year", key_s),
                                Attr.on_change(|v| SelectPeriodYear(key_s, v)),
                            ],
                            year_opts,
                        ),
                    ]),
                    Html.div([Attr.class("portico-adt-period-quarters")], [
                        Html.span([Attr.class("portico-adt-sublabel")], [Html.text("Quarter")]),
                        Html.div(
                            [
                                Attr.class("portico-adt-quarter-group"),
                                Attr.role("radiogroup"),
                                Attr.aria_label("Certification quarter"),
                            ],
                            quarter_btns,
                        ),
                    ]),
                ]),
                Html.div([Attr.class("portico-adt-period-preview")], [
                    Html.span([Attr.class("pill pill-primary mono"), Attr.data("period-preview", key_s)], [
                        Html.text(preview_text),
                    ]),
                ]),
            ],
        )
    }

    render_sla_scope_control : Model, Str, Str, { source_scope_field : Str, allow_notes : Bool }, Bool -> Html.VNode(Msg)
    render_sla_scope_control = |model, key_s, cur_val, cfg, is_disabled| {
        parsed = parse_sla_wire_parts(cur_val)
        total_items = model.sla_scope_items.len()
        sel_count = parsed.entries.len()
        sel_dims_count =
            parsed.entries
            |> List.fold(0.U64, |acc, e| acc + e.dims.len())

        body_node =
            if model.sla_scope_key.is_empty() {
                Html.div([Attr.class("portico-adt-selected-empty")], [
                    Html.text("Select a Domain or Sub-Domain above to load its governed data assets, data products, and live SLA dimensions."),
                ])
            } else {
                match model.sla_scope_status {
                    Loading | Idle => Html.div([Attr.class("portico-adt-loading")], [Html.text("Loading governed datasets and SLA targets…")])
                    Failed(e) => Html.div([Attr.class("portico-denied-note")], [Html.text("Unable to load SLA scope targets: ${e}")])
                    Loaded =>
                        if model.sla_scope_items.is_empty() {
                            Html.div([Attr.class("portico-adt-selected-empty")], [
                                Html.text("No catalog data assets or data products are registered in this scope yet."),
                            ])
                        } else {
                            cards =
                                model.sla_scope_items
                                |> List.map(|it| {
                                    selected_dims =
                                        parsed.entries
                                        |> List.fold(
                                            [],
                                            |acc, e| if e.asset_id == it.asset_id { e.dims } else { acc },
                                        )
                                    is_asset_selected = !selected_dims.is_empty()
                                    card_cls =
                                        if is_asset_selected {
                                            "portico-adt-sla-card is-selected"
                                        } else {
                                            "portico-adt-sla-card"
                                        }
                                    kind_badge = if it.asset_kind == "product" { "Data Product" } else { "Dataset" }
                                    kind_cls = if it.asset_kind == "product" { "pill pill-primary" } else { "pill pill-info" }
                                    dq_cls =
                                        if it.dq_score >= 97.U64 {
                                            "pill pill-success"
                                        } else if it.dq_score >= 93.U64 {
                                            "pill pill-warning"
                                        } else {
                                            "pill pill-danger"
                                        }
                                    dim_chips =
                                        it.sla_dimensions
                                        |> List.map(|d| {
                                            dim_active = selected_dims |> List.any(|sd| sd == d.key)
                                            chip_cls =
                                                if dim_active and d.status == "watch" {
                                                    "portico-adt-sla-chip is-active is-watch"
                                                } else if dim_active {
                                                    "portico-adt-sla-chip is-active"
                                                } else if d.status == "watch" {
                                                    "portico-adt-sla-chip is-watch"
                                                } else {
                                                    "portico-adt-sla-chip"
                                                }
                                            Html.button(
                                                [
                                                    Attr.type_("button"),
                                                    Attr.class(chip_cls),
                                                    Attr.attr("aria-pressed", if dim_active { "true" } else { "false" }),
                                                    Attr.disabled(is_disabled),
                                                    Attr.data("sla-dim", "${it.asset_id}:${d.key}"),
                                                    Attr.on_click(ToggleSlaDimension(key_s, it.asset_kind, it.asset_id, d.key)),
                                                ],
                                                [
                                                    Html.span([], [Html.text(d.label)]),
                                                    Html.small([], [Html.text("${d.observed} / ${d.target}")]),
                                                ],
                                            )
                                        })

                                    Html.div([Attr.class(card_cls), Attr.data("sla-asset", it.asset_id)], [
                                        Html.div([Attr.class("portico-adt-sla-head")], [
                                            Html.label([Attr.class("portico-adt-sla-toggle")], [
                                                Html.input(
                                                    [
                                                        Attr.type_("checkbox"),
                                                        Attr.prop_bool("checked", is_asset_selected),
                                                        Attr.disabled(is_disabled),
                                                        Attr.aria_label("Include ${it.name}"),
                                                        Attr.on_event("change", |_| ToggleSlaAsset(key_s, it.asset_kind, it.asset_id)),
                                                    ],
                                                    [],
                                                ),
                                                Html.strong([], [Html.text(it.name)]),
                                            ]),
                                            Html.div([Attr.class("portico-adt-sla-badges")], [
                                                Html.span([Attr.class(kind_cls)], [Html.text(kind_badge)]),
                                                Html.span([Attr.class("pill")], [Html.text(it.classification)]),
                                                Html.span([Attr.class(dq_cls)], [Html.text("${it.dq_score.to_str()}% DQ")]),
                                            ]),
                                        ]),
                                        Html.div([Attr.class("portico-adt-sla-dims")], dim_chips),
                                    ])
                                })

                            Html.div([Attr.class("w-stack")], [
                                Html.div([Attr.class("portico-adt-sla-toolbar")], [
                                    Html.span([Attr.class("mono text-muted"), Attr.data("sla-summary", key_s)], [
                                        Html.text("${sel_count.to_str()} of ${total_items.to_str()} assets · ${sel_dims_count.to_str()} SLAs selected"),
                                    ]),
                                    Html.div([Attr.class("w-inline")], [
                                        Html.button(
                                            [
                                                Attr.type_("button"),
                                                Attr.class("btn btn-sm"),
                                                Attr.disabled(is_disabled),
                                                Attr.data("sla-action", "select-all"),
                                                Attr.on_click(SlaSelectAll(key_s)),
                                            ],
                                            [Html.text("Select All (${total_items.to_str()})")],
                                        ),
                                        Html.button(
                                            [
                                                Attr.type_("button"),
                                                Attr.class("btn btn-sm"),
                                                Attr.disabled(is_disabled),
                                                Attr.data("sla-action", "watch-only"),
                                                Attr.on_click(SlaSelectWatch(key_s)),
                                            ],
                                            [Html.text("Watch Only")],
                                        ),
                                        Html.button(
                                            [
                                                Attr.type_("button"),
                                                Attr.class("btn btn-sm"),
                                                Attr.disabled(is_disabled or sel_count == 0.U64),
                                                Attr.data("sla-action", "clear"),
                                                Attr.on_click(SlaClearAll(key_s)),
                                            ],
                                            [Html.text("Clear")],
                                        ),
                                    ]),
                                ]),
                                Html.div([Attr.class("portico-adt-sla-list")], cards),
                            ])
                        }
                }
            }

        notes_node =
            if cfg.allow_notes {
                Html.div([Attr.class("portico-adt-sla-notes")], [
                    Html.label([Attr.attr("for", "wf-${key_s}-notes"), Attr.class("portico-adt-sublabel")], [
                        Html.text("Additional review notes (optional, max 500 chars)"),
                    ]),
                    Html.node(
                        "textarea",
                        [
                            Attr.id("wf-${key_s}-notes"),
                            Attr.class("portico-wf-control"),
                            Attr.attr("rows", "2"),
                            Attr.placeholder("Optional context for Data Stewards / SMEs reviewing this cycle…"),
                            Attr.value(parsed.notes),
                            Attr.prop_str("value", parsed.notes),
                            Attr.disabled(is_disabled or sel_count == 0.U64),
                            Attr.data("sla-notes", key_s),
                            Attr.on_input(|v| SlaNotesChanged(key_s, v)),
                        ],
                        [Html.text(parsed.notes)],
                    ),
                ])
            } else {
                Html.none({})
            }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "sla_scope"),
                Attr.data("field-key", key_s),
            ],
            [body_node, notes_node],
        )
    }

    entity_kind_label : Str -> Str
    entity_kind_label = |k| match k {
        "dataset" => "Dataset"
        "product" => "Data Product"
        "contract" => "Data Contract"
        "semantic_model" => "Semantic Model"
        _ => k
    }

    entity_kind_pill : Str -> Str
    entity_kind_pill = |k| match k {
        "dataset" => "pill pill-info"
        "product" => "pill pill-primary"
        "contract" => "pill pill-accent"
        "semantic_model" => "pill pill-success"
        _ => "pill"
    }

    render_entity_ref_control : Model, Str, Str, { allowed_kinds : List(FormTypes.EntityRefKind) }, Bool -> Html.VNode(Msg)
    render_entity_ref_control = |model, key_s, cur_val, cfg, is_disabled| {
        allowed_strs = cfg.allowed_kinds |> List.map(FormTypes.entity_ref_kind_to_str)
        search_val = get_entity_search(model.entity_searches, key_s)
        q_lower = PorticoWorkflow.ascii_lower(search_val.trim())

        selected_banner =
            if cur_val.trim().is_empty() {
                Html.div([Attr.class("portico-adt-selected-empty")], [
                    Html.text("No governed asset or model selected yet — choose one below."),
                ])
            } else {
                Html.div([Attr.class("portico-adt-selected-bar"), Attr.data("entity-selected", cur_val.trim())], [
                    Html.span([Attr.class("pill pill-primary")], [Html.text("Selected")]),
                    Html.strong([Attr.class("mono")], [Html.text(cur_val.trim())]),
                ])
            }

        list_body = match model.entities_status {
            Loading | Idle => Html.div([Attr.class("portico-adt-loading")], [Html.text("Loading governed catalog entities…")])
            Failed(e) => Html.div([Attr.class("portico-denied-note")], [Html.text("Unable to load entities: ${e}")])
            Loaded => {
                filtered =
                    model.entities
                    |> List.keep_if(|ent| {
                        kind_ok = allowed_strs.is_empty() or (allowed_strs |> List.any(|k| k == ent.entity_kind))
                        q_ok =
                            q_lower.is_empty()
                                or PorticoWorkflow.ascii_lower(ent.id).contains(q_lower)
                                or PorticoWorkflow.ascii_lower(ent.name).contains(q_lower)
                                or PorticoWorkflow.ascii_lower(ent.domain).contains(q_lower)
                                or PorticoWorkflow.ascii_lower(ent.subtitle).contains(q_lower)
                        kind_ok and q_ok
                    })
                if filtered.is_empty() {
                    Html.div([Attr.class("portico-adt-selected-empty")], [Html.text("No matching governed entities found.")])
                } else {
                    rows =
                        filtered
                        |> List.map(|ent| {
                            is_sel = cur_val.trim() == ent.id
                            cls = if is_sel { "portico-adt-entity-btn is-selected" } else { "portico-adt-entity-btn" }
                            class_pill =
                                if ent.classification == "CONFIDENTIAL" or ent.classification == "RESTRICTED" {
                                    "pill pill-warning"
                                } else {
                                    "pill"
                                }
                            Html.button(
                                [
                                    Attr.type_("button"),
                                    Attr.role("option"),
                                    Attr.attr("aria-selected", if is_sel { "true" } else { "false" }),
                                    Attr.class(cls),
                                    Attr.disabled(is_disabled),
                                    Attr.data("entity-option", ent.id),
                                    Attr.on_click(SelectEntityRef(key_s, ent.id)),
                                ],
                                [
                                    Html.div([Attr.class("portico-adt-entity-top")], [
                                        Html.span([Attr.class(entity_kind_pill(ent.entity_kind))], [Html.text(entity_kind_label(ent.entity_kind))]),
                                        Html.strong([], [Html.text(ent.name)]),
                                        Html.span([Attr.class(class_pill)], [Html.text(ent.classification)]),
                                    ]),
                                    Html.div([Attr.class("portico-adt-entity-sub")], [
                                        Html.span([Attr.class("mono text-muted")], [Html.text(ent.id)]),
                                        Html.span([Attr.class("text-muted")], [Html.text(ent.subtitle)]),
                                    ]),
                                ],
                            )
                        })
                    Html.div([Attr.class("portico-adt-entity-list"), Attr.role("listbox"), Attr.aria_label("Governed entities")], rows)
                }
            }
        }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "entity_ref"),
                Attr.data("field-key", key_s),
            ],
            [
                selected_banner,
                Html.input(
                    [
                        Attr.id("wf-${key_s}"),
                        Attr.type_("search"),
                        Attr.class("portico-wf-control portico-adt-search"),
                        Attr.placeholder("Search by name, dataset ID, contract URN, or domain…"),
                        Attr.value(search_val),
                        Attr.prop_str("value", search_val),
                        Attr.disabled(is_disabled),
                        Attr.data("entity-search", key_s),
                        Attr.on_input(|v| EntitySearchChanged(key_s, v)),
                    ],
                    [],
                ),
                list_body,
            ],
        )
    }

    render_schema_target_control : Model, Str, Str, { parent_entity_field : Str, allowed_kinds : List(FormTypes.SchemaTargetKind), allow_custom : Bool }, Bool -> Html.VNode(Msg)
    render_schema_target_control = |model, key_s, cur_val, cfg, is_disabled| {
        q_lower = PorticoWorkflow.ascii_lower(model.schema_target_search.trim())

        selected_banner =
            if cur_val.trim().is_empty() {
                Html.none({})
            } else {
                Html.div([Attr.class("portico-adt-selected-bar"), Attr.data("schema-target-selected", cur_val.trim())], [
                    Html.span([Attr.class("pill pill-primary")], [Html.text("Target")]),
                    Html.strong([Attr.class("mono")], [Html.text(cur_val.trim())]),
                ])
            }

        list_body =
            if model.schema_target_key.is_empty() {
                Html.div([Attr.class("portico-adt-selected-empty")], [
                    Html.text("Select a parent dataset, contract, or semantic model above to inspect its live columns and metrics."),
                ])
            } else {
                match model.schema_target_status {
                    Loading | Idle => Html.div([Attr.class("portico-adt-loading")], [Html.text("Loading columns and semantic metrics…")])
                    Failed(e) => Html.div([Attr.class("portico-denied-note")], [Html.text("Unable to load schema targets: ${e}")])
                    Loaded => {
                        filtered =
                            model.schema_targets
                            |> List.keep_if(|st|
                                q_lower.is_empty()
                                    or PorticoWorkflow.ascii_lower(st.id).contains(q_lower)
                                    or PorticoWorkflow.ascii_lower(st.name).contains(q_lower)
                                    or PorticoWorkflow.ascii_lower(st.data_type).contains(q_lower)
                            )
                        if filtered.is_empty() {
                            Html.div([Attr.class("portico-adt-selected-empty")], [
                                Html.text("No matching physical columns or semantic metrics in the selected asset."),
                            ])
                        } else {
                            chips =
                                filtered
                                |> List.map(|st| {
                                    is_sel = cur_val.trim() == st.id
                                    cls = if is_sel { "portico-adt-target-btn is-selected" } else { "portico-adt-target-btn" }
                                    k_lbl = if st.target_kind == "metric" { "Metric" } else if st.target_kind == "entity" { "Entity" } else { "Col" }
                                    cls_node =
                                        if st.cls_policy.is_empty() {
                                            Html.none({})
                                        } else {
                                            Html.span([Attr.class("pill pill-warning mono")], [Html.text(st.cls_policy)])
                                        }
                                    Html.button(
                                        [
                                            Attr.type_("button"),
                                            Attr.class(cls),
                                            Attr.attr("aria-pressed", if is_sel { "true" } else { "false" }),
                                            Attr.disabled(is_disabled),
                                            Attr.data("schema-target-option", st.id),
                                            Attr.on_click(SelectSchemaTarget(key_s, st.id)),
                                        ],
                                        [
                                            Html.div([Attr.class("portico-adt-entity-top")], [
                                                Html.span([Attr.class("pill pill-info")], [Html.text(k_lbl)]),
                                                Html.strong([Attr.class("mono")], [Html.text(st.id)]),
                                                Html.span([Attr.class("pill mono")], [Html.text(st.data_type)]),
                                                cls_node,
                                            ]),
                                            Html.small([Attr.class("text-muted")], [Html.text(st.detail)]),
                                        ],
                                    )
                                })
                            Html.div([Attr.class("portico-adt-target-list")], chips)
                        }
                    }
                }
            }

        custom_node =
            if cfg.allow_custom {
                Html.div([Attr.class("portico-adt-sla-notes")], [
                    Html.label([Attr.attr("for", "wf-${key_s}"), Attr.class("portico-adt-sublabel")], [
                        Html.text("Or enter a new / custom column or metric identifier"),
                    ]),
                    Html.input(
                        [
                            Attr.id("wf-${key_s}"),
                            Attr.type_("text"),
                            Attr.class("portico-wf-control mono"),
                            Attr.placeholder("e.g. fee_bps or asset_mgmt.finance.aum_gaap"),
                            Attr.value(cur_val),
                            Attr.prop_str("value", cur_val),
                            Attr.disabled(is_disabled),
                            Attr.data("schema-target-custom", key_s),
                            Attr.on_input(|v| SelectSchemaTarget(key_s, v)),
                        ],
                        [],
                    ),
                ])
            } else {
                Html.none({})
            }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "schema_target"),
                Attr.data("field-key", key_s),
            ],
            [
                selected_banner,
                Html.input(
                    [
                        Attr.type_("search"),
                        Attr.class("portico-wf-control portico-adt-search"),
                        Attr.placeholder("Filter columns or metrics…"),
                        Attr.value(model.schema_target_search),
                        Attr.prop_str("value", model.schema_target_search),
                        Attr.disabled(is_disabled or model.schema_target_key.is_empty()),
                        Attr.data("schema-target-search", key_s),
                        Attr.on_input(|v| SchemaTargetSearchChanged(v)),
                    ],
                    [],
                ),
                list_body,
                custom_node,
            ],
        )
    }

    render_classification_control : Str, Str, { allowed_tiers : List(FormTypes.DataClassification), show_sod_impact : Bool }, Bool -> Html.VNode(Msg)
    render_classification_control = |key_s, cur_val, cfg, is_disabled| {
        tiers =
            if cfg.allowed_tiers.is_empty() {
                [Public, Internal, Confidential, Restricted]
            } else {
                cfg.allowed_tiers
            }
        cur_upper = PorticoWorkflow.ascii_lower(cur_val.trim())
        btns =
            tiers
            |> List.map(|t| {
                t_str = FormTypes.classification_to_str(t)
                t_low = PorticoWorkflow.ascii_lower(t_str)
                is_active = cur_upper == t_low
                tone_cls =
                    match t {
                        Public => "is-public"
                        Internal => "is-internal"
                        Confidential => "is-confidential"
                        Restricted => "is-restricted"
                    }
                cls =
                    if is_active {
                        "portico-adt-class-btn ${tone_cls} is-active"
                    } else {
                        "portico-adt-class-btn ${tone_cls}"
                    }
                sub =
                    match t {
                        Public => "Open"
                        Internal => "Steward"
                        Confidential => "Owner + Steward SoD"
                        Restricted => "Governor SoD + CLS"
                    }
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.role("radio"),
                        Attr.attr("aria-checked", if is_active { "true" } else { "false" }),
                        Attr.class(cls),
                        Attr.disabled(is_disabled),
                        Attr.data("classification-tier", t_str),
                        Attr.on_click(SelectClassification(key_s, t_str)),
                    ],
                    [
                        Html.strong([], [Html.text(t_str)]),
                        Html.small([], [Html.text(sub)]),
                    ],
                )
            })

        impact_callout =
            if !cfg.show_sod_impact {
                Html.none({})
            } else {
                match FormTypes.parse_classification(cur_val) {
                    Err(_) => Html.none({})
                    Ok(tier) => {
                        note = FormTypes.classification_sod_note(tier)
                        needs_sod = FormTypes.classification_requires_sod(tier)
                        badge =
                            if needs_sod {
                                Html.span([Attr.class("pill pill-warning")], [Html.text("SoD Required")])
                            } else {
                                Html.span([Attr.class("pill pill-success")], [Html.text("Standard")])
                            }
                        Html.div([Attr.class("portico-adt-selected-bar"), Attr.data("classification-impact", key_s)], [
                            badge,
                            Html.span([], [Html.text(note)]),
                        ])
                    }
                }
            }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "classification"),
                Attr.data("field-key", key_s),
            ],
            [
                Html.div(
                    [
                        Attr.class("portico-adt-class-group"),
                        Attr.role("radiogroup"),
                        Attr.aria_label("Data classification tier"),
                    ],
                    btns,
                ),
                impact_callout,
            ],
        )
    }

    render_bounded_measure_control : Str, Str, { measure_kind : FormTypes.MeasureKind, min_val : U64, max_val : U64, presets : List(U64) }, Bool -> Html.VNode(Msg)
    render_bounded_measure_control = |key_s, cur_val, cfg, is_disabled| {
        unit_lbl = FormTypes.measure_unit_label(cfg.measure_kind)
        preset_btns =
            cfg.presets
            |> List.map(|p| {
                ps = p.to_str()
                is_active = cur_val.trim() == ps
                cls = if is_active { "portico-adt-preset-btn is-active" } else { "portico-adt-preset-btn" }
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class(cls),
                        Attr.disabled(is_disabled),
                        Attr.data("measure-preset", ps),
                        Attr.on_click(SelectMeasurePreset(key_s, ps)),
                    ],
                    [Html.text("${ps} ${unit_lbl}")],
                )
            })

        tone_pill =
            match PorticoWorkflow.parse_u64(cur_val.trim()) {
                Err(_) => Html.span([Attr.class("pill")], [Html.text("${cfg.min_val.to_str()}–${cfg.max_val.to_str()} ${unit_lbl}")])
                Ok(n) => match FormTypes.parse_bounded_measure(cfg.measure_kind, n, cfg.min_val, cfg.max_val) {
                    Err(_) => Html.span([Attr.class("pill pill-danger")], [Html.text("Out of range")])
                    Ok(m) => {
                        t = FormTypes.bounded_measure_tone(m)
                        p_cls =
                            if t == "healthy" {
                                "pill pill-success"
                            } else if t == "watch" {
                                "pill pill-warning"
                            } else {
                                "pill pill-danger"
                            }
                        Html.span([Attr.class(p_cls), Attr.data("measure-tone", t)], [
                            Html.text("${n.to_str()} ${unit_lbl} · ${t}"),
                        ])
                    }
                }
            }

        preset_row =
            if preset_btns.is_empty() {
                Html.none({})
            } else {
                Html.div([Attr.class("w-inline")], preset_btns)
            }

        max_attr = if cfg.max_val > 0.U64 { Attr.attr("max", cfg.max_val.to_str()) } else { Attr.none({}) }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "bounded_measure"),
                Attr.data("field-key", key_s),
            ],
            [
                preset_row,
                Html.div([Attr.class("portico-adt-measure-row")], [
                    Html.input(
                        [
                            Attr.id("wf-${key_s}"),
                            Attr.type_("number"),
                            Attr.attr("step", "1"),
                            Attr.attr("min", cfg.min_val.to_str()),
                            max_attr,
                            Attr.class("portico-wf-control portico-adt-measure-input"),
                            Attr.value(cur_val),
                            Attr.prop_str("value", cur_val),
                            Attr.disabled(is_disabled),
                            Attr.data("measure-input", key_s),
                            Attr.on_input(|v| FieldChanged(key_s, v)),
                        ],
                        [],
                    ),
                    tone_pill,
                ]),
            ],
        )
    }

    render_sla_target_control : Model, Str, Str, { parent_entity_field : Str, property_field : Str, compare_against_field : Str, sync_weakened_field : Str }, Bool -> Html.VNode(Msg)
    render_sla_target_control = |model, key_s, cur_val, cfg, is_disabled| {
        presets = ["5 minutes", "15 minutes", "30 minutes", "250 ms", "500 ms", "99.95%", "99.90%", "365 days"]
        preset_btns =
            presets
            |> List.map(|p| {
                is_active = cur_val.trim() == p
                cls = if is_active { "portico-adt-preset-btn is-active" } else { "portico-adt-preset-btn" }
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class(cls),
                        Attr.disabled(is_disabled),
                        Attr.data("sla-preset", p),
                        Attr.on_click(SlaTargetChanged(key_s, p)),
                    ],
                    [Html.text(p)],
                )
            })

        live_sla_btns =
            if model.contract_slas.is_empty() {
                Html.none({})
            } else {
                chips =
                    model.contract_slas
                    |> List.map(|s|
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class("portico-adt-preset-btn"),
                                Attr.disabled(is_disabled),
                                Attr.data("live-sla", s.property),
                                Attr.on_click(SlaTargetChanged(key_s, s.current_value)),
                            ],
                            [Html.text("${s.label}: ${s.current_value}")],
                        )
                    )
                Html.div([Attr.class("w-stack")], [
                    Html.span([Attr.class("portico-adt-sublabel")], [Html.text("Live Data Contract Targets")]),
                    Html.div([Attr.class("w-inline")], chips),
                ])
            }

        weakened_callout =
            if cfg.compare_against_field.is_empty() {
                Html.none({})
            } else {
                base_raw = PorticoWorkflow.get_entry(model.form_state, cfg.compare_against_field)
                prop_name =
                    if cfg.property_field.is_empty() {
                        "freshness"
                    } else {
                        PorticoWorkflow.get_entry(model.form_state, cfg.property_field)
                    }
                match (FormTypes.parse_sla_target(base_raw), FormTypes.parse_sla_target(cur_val)) {
                    (Ok(c), Ok(p)) => match FormTypes.is_sla_weakened(prop_name, c, p) {
                        Ok(True) => Html.div([Attr.class("portico-adt-selected-bar"), Attr.data("sla-weakened-diff", "weakened")], [
                            Html.span([Attr.class("pill pill-warning")], [Html.text("Weakened SLA Detected")]),
                            Html.span([], [Html.text("Auto-routes to parallel Enterprise Governor + Consumer Acknowledgement.")]),
                        ])
                        Ok(False) => Html.div([Attr.class("portico-adt-selected-bar"), Attr.data("sla-weakened-diff", "tightened")], [
                            Html.span([Attr.class("pill pill-success")], [Html.text("Tightened / Neutral SLA")]),
                            Html.span([], [Html.text("Eligible for streamlined Data Owner Sign-Off.")]),
                        ])
                        Err(e) => Html.div([Attr.class("portico-denied-note")], [Html.text(e)])
                    }
                    _ => Html.none({})
                }
            }

        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "sla_target"),
                Attr.data("field-key", key_s),
            ],
            [
                live_sla_btns,
                Html.div([Attr.class("w-inline")], preset_btns),
                Html.input(
                    [
                        Attr.id("wf-${key_s}"),
                        Attr.type_("text"),
                        Attr.class("portico-wf-control mono"),
                        Attr.placeholder("e.g. 15 minutes, 250 ms, 99.95%, 365 days"),
                        Attr.value(cur_val),
                        Attr.prop_str("value", cur_val),
                        Attr.disabled(is_disabled),
                        Attr.data("sla-target-input", key_s),
                        Attr.on_input(|v| SlaTargetChanged(key_s, v)),
                    ],
                    [],
                ),
                weakened_callout,
            ],
        )
    }

    render_semver_control : Str, Str, { allow_prerelease : Bool }, Bool -> Html.VNode(Msg)
    render_semver_control = |key_s, cur_val, cfg, is_disabled| {
        rc_btn =
            if cfg.allow_prerelease {
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class("portico-adt-preset-btn"),
                        Attr.disabled(is_disabled),
                        Attr.data("semver-bump", "rc"),
                        Attr.on_click(BumpSemVer(key_s, "rc")),
                    ],
                    [Html.text("+rc1")],
                )
            } else {
                Html.none({})
            }
        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "semver"),
                Attr.data("field-key", key_s),
            ],
            [
                Html.div([Attr.class("w-inline")], [
                    Html.button([Attr.type_("button"), Attr.class("portico-adt-preset-btn"), Attr.disabled(is_disabled), Attr.data("semver-bump", "patch"), Attr.on_click(BumpSemVer(key_s, "patch"))], [Html.text("+Patch")]),
                    Html.button([Attr.type_("button"), Attr.class("portico-adt-preset-btn"), Attr.disabled(is_disabled), Attr.data("semver-bump", "minor"), Attr.on_click(BumpSemVer(key_s, "minor"))], [Html.text("+Minor")]),
                    Html.button([Attr.type_("button"), Attr.class("portico-adt-preset-btn"), Attr.disabled(is_disabled), Attr.data("semver-bump", "major"), Attr.on_click(BumpSemVer(key_s, "major"))], [Html.text("+Major")]),
                    rc_btn,
                ]),
                Html.input(
                    [
                        Attr.id("wf-${key_s}"),
                        Attr.type_("text"),
                        Attr.class("portico-wf-control mono"),
                        Attr.placeholder("e.g. v1.2.0 or v0.9.0-rc2"),
                        Attr.value(cur_val),
                        Attr.prop_str("value", cur_val),
                        Attr.disabled(is_disabled),
                        Attr.data("semver-input", key_s),
                        Attr.on_input(|v| FieldChanged(key_s, v)),
                    ],
                    [],
                ),
            ],
        )
    }

    render_partition_key_control : Str, Str, Bool -> Html.VNode(Msg)
    render_partition_key_control = |key_s, cur_val, is_disabled| {
        venues = ["IEX", "NASDAQ", "NYSE", "BATS", "ARCA", "CBOE"]
        btns =
            venues
            |> List.map(|v| {
                is_active = PorticoWorkflow.ascii_lower(cur_val.trim()) == PorticoWorkflow.ascii_lower(v)
                cls = if is_active { "portico-adt-preset-btn is-active" } else { "portico-adt-preset-btn" }
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class(cls),
                        Attr.disabled(is_disabled),
                        Attr.data("partition-venue", v),
                        Attr.on_click(SelectPartition(key_s, v)),
                    ],
                    [Html.text(v)],
                )
            })
        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "partition_key"),
                Attr.data("field-key", key_s),
            ],
            [
                Html.div([Attr.class("w-inline")], btns),
                Html.input(
                    [
                        Attr.id("wf-${key_s}"),
                        Attr.type_("text"),
                        Attr.class("portico-wf-control mono"),
                        Attr.placeholder("Or enter date/custom partition (e.g. 2026-12-10, EMEA-EQ)…"),
                        Attr.value(cur_val),
                        Attr.prop_str("value", cur_val),
                        Attr.disabled(is_disabled),
                        Attr.data("partition-input", key_s),
                        Attr.on_input(|v| SelectPartition(key_s, v)),
                    ],
                    [],
                ),
            ],
        )
    }

    render_slice_ref_control : Model, Str, Str, Bool -> Html.VNode(Msg)
    render_slice_ref_control = |model, key_s, cur_val, is_disabled| {
        body = match model.slices_status {
            Loading | Idle => Html.div([Attr.class("portico-adt-loading")], [Html.text("Loading platform capabilities…")])
            Failed(e) => Html.div([Attr.class("portico-denied-note")], [Html.text("Unable to load capabilities: ${e}")])
            Loaded => {
                rows =
                    model.slices
                    |> List.map(|sl| {
                        is_sel = cur_val.trim() == sl.id
                        cls = if is_sel { "portico-adt-target-btn is-selected" } else { "portico-adt-target-btn" }
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class(cls),
                                Attr.disabled(is_disabled),
                                Attr.data("slice-option", sl.id),
                                Attr.on_click(SelectSlice(key_s, sl.id)),
                            ],
                            [
                                Html.div([Attr.class("portico-adt-entity-top")], [
                                    Html.span([Attr.class("pill pill-primary mono")], [Html.text(sl.id)]),
                                    Html.strong([], [Html.text(sl.name)]),
                                    Html.span([Attr.class("pill")], [Html.text("${sl.widget_count.to_str()} widgets · ${sl.route_count.to_str()} routes")]),
                                ]),
                            ],
                        )
                    })
                Html.div([Attr.class("portico-adt-target-list")], rows)
            }
        }
        Html.div([Attr.class("portico-adt-box"), Attr.data("field-kind", "slice_ref"), Attr.data("field-key", key_s)], [body])
    }

    render_delegation_ref_control : Model, Str, Str, { role : Str, linked_field : Str }, Bool -> Html.VNode(Msg)
    render_delegation_ref_control = |model, key_s, cur_val, cfg, is_disabled| {
        body = match model.delegations_status {
            Loading | Idle => Html.div([Attr.class("portico-adt-loading")], [Html.text("Loading active AI Agent OBO delegations…")])
            Failed(e) => Html.div([Attr.class("portico-denied-note")], [Html.text("Unable to load delegations: ${e}")])
            Loaded => {
                rows =
                    model.delegations
                    |> List.map(|d| {
                        primary = if cfg.role == "delegation_id" { d.delegation_id } else { d.agent_id }
                        linked = if cfg.role == "delegation_id" { d.agent_id } else { d.delegation_id }
                        is_sel = cur_val.trim() == primary
                        cls = if is_sel { "portico-adt-entity-btn is-selected" } else { "portico-adt-entity-btn" }
                        st_pill = if d.revoked { Html.span([Attr.class("pill pill-danger")], [Html.text("REVOKED")]) } else { Html.span([Attr.class("pill pill-success")], [Html.text("ACTIVE")]) }
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class(cls),
                                Attr.disabled(is_disabled),
                                Attr.data("delegation-option", primary),
                                Attr.on_click(SelectDelegation(key_s, primary, cfg.linked_field, linked)),
                            ],
                            [
                                Html.div([Attr.class("portico-adt-entity-top")], [
                                    Html.strong([Attr.class("mono")], [Html.text(d.agent_id)]),
                                    Html.span([Attr.class("pill pill-info mono")], [Html.text(d.delegation_id)]),
                                    st_pill,
                                ]),
                                Html.div([Attr.class("portico-adt-entity-sub")], [
                                    Html.span([Attr.class("text-muted")], [Html.text("Subject: ${d.subject_name}")]),
                                    Html.span([Attr.class("text-muted")], [Html.text(d.ceiling)]),
                                ]),
                            ],
                        )
                    })
                Html.div([Attr.class("portico-adt-entity-list")], rows)
            }
        }
        Html.div([Attr.class("portico-adt-box"), Attr.data("field-kind", "delegation_ref"), Attr.data("field-key", key_s)], [body])
    }

    render_action_scopes_control : Model, Str, Str, Bool -> Html.VNode(Msg)
    render_action_scopes_control = |model, key_s, cur_val, is_disabled| {
        selected_list =
            cur_val.split_on(",")
            |> List.map(|s| s.trim())
            |> List.keep_if(|s| !s.is_empty())
        chips =
            model.action_options
            |> List.map(|act| {
                is_sel = selected_list |> List.any(|x| x == act)
                cls = if is_sel { "portico-adt-preset-btn is-active mono" } else { "portico-adt-preset-btn mono" }
                Html.button(
                    [
                        Attr.type_("button"),
                        Attr.class(cls),
                        Attr.disabled(is_disabled),
                        Attr.data("action-scope", act),
                        Attr.on_click(ToggleActionScope(key_s, act)),
                    ],
                    [Html.text(act)],
                )
            })
        Html.div(
            [
                Attr.class("portico-adt-box"),
                Attr.data("field-kind", "action_scopes"),
                Attr.data("field-key", key_s),
            ],
            [
                Html.div([Attr.class("w-inline")], chips),
                Html.node(
                    "textarea",
                    [
                        Attr.id("wf-${key_s}"),
                        Attr.class("portico-wf-control"),
                        Attr.attr("rows", "2"),
                        Attr.placeholder("Selected Action::* permission scopes and ceiling notes…"),
                        Attr.value(cur_val),
                        Attr.prop_str("value", cur_val),
                        Attr.disabled(is_disabled),
                        Attr.on_input(|v| FieldChanged(key_s, v)),
                    ],
                    [Html.text(cur_val)],
                ),
            ],
        )
    }

    render_field_control : Model, PorticoWorkflow.FormFieldSpec, Str, Str -> Html.VNode(Msg)
    render_field_control = |model, field, key_s, cur_val| {
        is_disabled = model.read_only or model.submitting
        input_id = "wf-${key_s}"
        has_err = match PorticoWorkflow.field_error(model.form_state, key_s) {
            Ok(_) => True
            Err(_) => False
        }
        invalid_attr = if has_err { Attr.attr("aria-invalid", "true") } else { Attr.none({}) }
        desc_attr = if field.help_text.is_empty() { Attr.none({}) } else { Attr.attr("aria-describedby", "wf-help-${key_s}") }
        req_attr = if field.required { Attr.attr("required", "true") } else { Attr.none({}) }
        match field.kind {
            ReadOnlyContext(ctx_val) => {
                raw_shown = if cur_val.is_empty() { ctx_val } else { cur_val }
                shown = if raw_shown.trim().is_empty() { "—" } else { raw_shown }
                Html.div(
                    [
                        Attr.class("w-row"),
                        Attr.data("field-kind", "read_only_context"),
                        Attr.data("field-key", key_s),
                    ],
                    [
                        Html.span([Attr.class("text-muted")], [Html.text(field.label)]),
                        Html.span([Attr.class("pill pill-info mono")], [Html.text(shown)]),
                    ],
                )
            }

            TaxonomyScope(constraint) =>
                render_taxonomy_scope_control(model, key_s, cur_val, constraint, is_disabled)

            CertificationPeriod(cfg) =>
                render_certification_period_control(key_s, cur_val, cfg, is_disabled)

            SlaScope(cfg) =>
                render_sla_scope_control(model, key_s, cur_val, cfg, is_disabled)

            EntityRef(cfg) =>
                render_entity_ref_control(model, key_s, cur_val, cfg, is_disabled)

            SchemaTarget(cfg) =>
                render_schema_target_control(model, key_s, cur_val, cfg, is_disabled)

            Classification(cfg) =>
                render_classification_control(key_s, cur_val, cfg, is_disabled)

            BoundedMeasure(cfg) =>
                render_bounded_measure_control(key_s, cur_val, cfg, is_disabled)

            SlaTarget(cfg) =>
                render_sla_target_control(model, key_s, cur_val, cfg, is_disabled)

            SemVer(cfg) =>
                render_semver_control(key_s, cur_val, cfg, is_disabled)

            PartitionKey(_) =>
                render_partition_key_control(key_s, cur_val, is_disabled)

            SliceRef =>
                render_slice_ref_control(model, key_s, cur_val, is_disabled)

            DelegationRef(cfg) =>
                render_delegation_ref_control(model, key_s, cur_val, cfg, is_disabled)

            ActionScopes =>
                render_action_scopes_control(model, key_s, cur_val, is_disabled)

            Text(cfg) => {
                ph_text =
                    if field.help_text.is_empty() {
                        "Click to enter ${field.label}..."
                    } else {
                        "Click to type — ${field.help_text}"
                    }
                cur_len = cur_val.trim().to_utf8().len()
                is_ready = cur_len >= cfg.min_len and (cfg.max_len == 0 or cur_len <= cfg.max_len)
                meta_cls = if is_ready and cur_len > 0 { "portico-wf-char-meta is-ready" } else { "portico-wf-char-meta" }
                min_part = if cfg.min_len > 0 { " · min ${cfg.min_len.to_str()}" } else { "" }
                max_part = if cfg.max_len > 0 { " / max ${cfg.max_len.to_str()}" } else { "" }
                counter_text = "${cur_len.to_str()} chars${min_part}${max_part}"
                hint_right = if model.read_only { "Read-only" } else { "Click box to edit" }
                if cfg.multiline {
                    Html.div([Attr.class("w-stack")], [
                        Html.node(
                            "textarea",
                            [
                                Attr.id(input_id),
                                Attr.attr("name", key_s),
                                Attr.class("portico-wf-control portico-wf-control-textarea"),
                                Attr.attr("rows", "4"),
                                Attr.placeholder(ph_text),
                                Attr.value(cur_val),
                                Attr.prop_str("value", cur_val),
                                Attr.disabled(is_disabled),
                                req_attr,
                                desc_attr,
                                invalid_attr,
                                Attr.data("field-kind", "text"),
                                Attr.data("field-key", key_s),
                                Attr.on_input(|v| FieldChanged(key_s, v)),
                            ],
                            [Html.text(cur_val)],
                        ),
                        Html.div([Attr.class(meta_cls), Attr.data("char-counter", key_s)], [
                            Html.span([], [Html.text(hint_right)]),
                            Html.span([], [Html.text(counter_text)]),
                        ]),
                    ])
                } else {
                    Html.input(
                        [
                            Attr.id(input_id),
                            Attr.attr("name", key_s),
                            Attr.class("portico-wf-control"),
                            Attr.type_("text"),
                            Attr.placeholder(ph_text),
                            Attr.value(cur_val),
                            Attr.prop_str("value", cur_val),
                            Attr.disabled(is_disabled),
                            req_attr,
                            desc_attr,
                            invalid_attr,
                            Attr.data("field-kind", "text"),
                            Attr.data("field-key", key_s),
                            Attr.on_input(|v| FieldChanged(key_s, v)),
                        ],
                        [],
                    )
                }
            }

            Integer(bounds) => {
                min_attr = if bounds.has_min { Attr.attr("min", bounds.min_val.to_str()) } else { Attr.none({}) }
                max_attr = if bounds.has_max { Attr.attr("max", bounds.max_val.to_str()) } else { Attr.none({}) }
                Html.input(
                    [
                        Attr.id(input_id),
                        Attr.attr("name", key_s),
                        Attr.class("portico-wf-control"),
                        Attr.type_("number"),
                        Attr.attr("step", "1"),
                        Attr.placeholder("Enter whole number..."),
                        min_attr,
                        max_attr,
                        Attr.value(cur_val),
                        Attr.prop_str("value", cur_val),
                        Attr.disabled(is_disabled),
                        req_attr,
                        desc_attr,
                        invalid_attr,
                        Attr.data("field-kind", "integer"),
                        Attr.data("field-key", key_s),
                        Attr.on_input(|v| FieldChanged(key_s, v)),
                    ],
                    [],
                )
            }

            Decimal => Html.input(
                [
                    Attr.id(input_id),
                    Attr.attr("name", key_s),
                    Attr.class("portico-wf-control"),
                    Attr.type_("number"),
                    Attr.attr("step", "any"),
                    Attr.placeholder("Enter numeric value..."),
                    Attr.value(cur_val),
                    Attr.prop_str("value", cur_val),
                    Attr.disabled(is_disabled),
                    req_attr,
                    desc_attr,
                    invalid_attr,
                    Attr.data("field-kind", "decimal"),
                    Attr.data("field-key", key_s),
                    Attr.on_input(|v| FieldChanged(key_s, v)),
                ],
                [],
            )

            Boolean(cfg) => {
                is_true = cur_val.trim() == "true"
                active_text = if is_true { cfg.true_label } else { cfg.false_label }
                Html.div([Attr.class("w-inline"), Attr.data("field-kind", "boolean"), Attr.data("field-key", key_s)], [
                    Html.label([Attr.class("portico-wf-attestation-box")], [
                        Html.input(
                            [
                                Attr.id(input_id),
                                Attr.attr("name", key_s),
                                Attr.type_("checkbox"),
                                if is_true { Attr.attr("checked", "true") } else { Attr.none({}) },
                                Attr.prop_bool("checked", is_true),
                                Attr.disabled(is_disabled),
                                Attr.aria_label(field.label),
                                Attr.on_event("change", |ev|
                                    FieldChanged(key_s, if Js.event_target_checked(ev) { "true" } else { "false" })
                                ),
                            ],
                            [],
                        ),
                        Html.span([Attr.class("pill")], [Html.text(active_text)]),
                    ]),
                ])
            }

            SingleSelect(options) => {
                placeholder_opt = Html.option(
                    [Attr.value(""), Attr.prop_bool("selected", cur_val.is_empty())],
                    [Html.text("— Select an option —")],
                )
                opt_nodes =
                    options
                    |> List.map(|opt|
                        Html.option(
                            [Attr.value(opt.value), Attr.prop_bool("selected", cur_val == opt.value)],
                            [Html.text(opt.label)],
                        )
                    )
                    |> List.prepend(placeholder_opt)
                Html.select(
                    [
                        Attr.id(input_id),
                        Attr.attr("name", key_s),
                        Attr.class("portico-wf-control"),
                        Attr.value(cur_val),
                        Attr.prop_str("value", cur_val),
                        Attr.disabled(is_disabled),
                        req_attr,
                        desc_attr,
                        invalid_attr,
                        Attr.data("field-kind", "single_select"),
                        Attr.data("field-key", key_s),
                        Attr.on_change(|v| FieldChanged(key_s, v)),
                    ],
                    opt_nodes,
                )
            }

            MultiSelect(options) => {
                selected_list =
                    cur_val.split_on(",")
                    |> List.map(|s| s.trim())
                    |> List.keep_if(|s| !s.is_empty())
                chips =
                    options
                    |> List.map(|opt| {
                        is_sel = selected_list |> List.any(|v| v == opt.value)
                        cls = if is_sel { "w-filter-chip is-active" } else { "w-filter-chip" }
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class(cls),
                                Attr.disabled(is_disabled),
                                Attr.data("multi-option", opt.value),
                                Attr.on_click(ToggleMultiOption(key_s, opt.value)),
                            ],
                            [Html.text(opt.label)],
                        )
                    })
                Html.div(
                    [Attr.class("w-inline"), Attr.data("field-kind", "multi_select"), Attr.data("field-key", key_s)],
                    chips,
                )
            }

            DateTime => Html.input(
                [
                    Attr.id(input_id),
                    Attr.attr("name", key_s),
                    Attr.class("portico-wf-control"),
                    Attr.type_("datetime-local"),
                    Attr.value(cur_val),
                    Attr.prop_str("value", cur_val),
                    Attr.disabled(is_disabled),
                    req_attr,
                    desc_attr,
                    invalid_attr,
                    Attr.data("field-kind", "date_time"),
                    Attr.data("field-key", key_s),
                    Attr.on_input(|v| FieldChanged(key_s, v)),
                ],
                [],
            )

            Attestation(statement) => {
                is_checked = cur_val.trim() == "true"
                Html.label(
                    [
                        Attr.class("portico-wf-attestation-box"),
                        Attr.data("field-kind", "attestation"),
                        Attr.data("field-key", key_s),
                    ],
                    [
                        Html.input(
                            [
                                Attr.id(input_id),
                                Attr.attr("name", key_s),
                                Attr.type_("checkbox"),
                                if is_checked { Attr.attr("checked", "true") } else { Attr.none({}) },
                                Attr.prop_bool("checked", is_checked),
                                Attr.disabled(is_disabled),
                                invalid_attr,
                                Attr.aria_label(statement),
                                Attr.on_event("change", |ev|
                                    FieldChanged(key_s, if Js.event_target_checked(ev) { "true" } else { "false" })
                                ),
                            ],
                            [],
                        ),
                        Html.span([], [Html.text(statement)]),
                    ],
                )
            }
        }
    }

    render_field : Model, PorticoWorkflow.FormFieldSpec -> Html.VNode(Msg)
    render_field = |model, field|
        if !PorticoWorkflow.is_field_visible(field, model.form_state) {
            Html.none({})
        } else {
            key_s = PorticoWorkflow.field_key_str(field.key)
            cur_val = PorticoWorkflow.get_entry(model.form_state, key_s)
            branch_pill =
                if field.branch_label.is_empty() {
                    Html.none({})
                } else {
                    Html.span([Attr.class("pill pill-accent")], [Html.text(field.branch_label)])
                }
            wrap_cls = if field.branch_label.is_empty() { "portico-wf-field" } else { "portico-wf-field portico-adt-branch-field" }
            match field.kind {
                ReadOnlyContext(_) =>
                    Html.div([Attr.class("w-card"), Attr.data("wf-field", key_s)], [
                        render_field_control(model, field, key_s, cur_val),
                    ])
                _ =>
                    Html.div([Attr.class(wrap_cls), Attr.data("wf-field", key_s)], [
                        branch_pill,
                        render_field_label(model, field),
                        render_field_control(model, field, key_s, cur_val),
                        render_field_error(model.form_state, key_s),
                    ])
            }
        }

    action_button_class : Str -> Str
    action_button_class = |style| match PorticoWorkflow.ascii_lower(style.trim()) {
        "primary" => "btn btn-primary"
        "danger" => "btn btn-danger"
        _ => "btn"
    }

    effective_actions : Model -> List(PorticoWorkflow.TaskActionSpec)
    effective_actions = |model|
        if !model.actions.is_empty() {
            model.actions
        } else if model.mode == "start" {
            [{ outcome: "start", label: "Start Workflow", style: "primary", requires_valid_form: True }]
        } else if model.mode == "endpoint" {
            lbl = if model.submit_label.trim().is_empty() { "Submit" } else { model.submit_label.trim() }
            [{ outcome: "submit", label: lbl, style: "primary", requires_valid_form: True }]
        } else if model.mode == "preview" {
            lbl = if model.submit_label.trim().is_empty() { "Validate & Inspect JSON" } else { model.submit_label.trim() }
            [{ outcome: "preview", label: lbl, style: "primary", requires_valid_form: True }]
        } else {
            []
        }

    render_actions : Model -> Html.VNode(Msg)
    render_actions = |model| {
        acts = effective_actions(model)
        if model.read_only {
            Html.div([Attr.class("w-row"), Attr.data("wf-actions", "read-only")], [
                Html.span([Attr.class("pill pill-warning"), Attr.data("read-only-pill", "true")], [
                    Html.text("Read-Only"),
                ]),
                Html.div(
                    [Attr.class("w-inline")],
                    acts
                    |> List.map(|act|
                        Html.button(
                            [
                                Attr.type_("button"),
                                Attr.class(action_button_class(act.style)),
                                Attr.disabled(True),
                                Attr.data("workflow-outcome", act.outcome),
                            ],
                            [Html.text(act.label)],
                        )
                    ),
                ),
            ])
        } else {
            btns =
                acts
                |> List.map(|act|
                    Html.button(
                        [
                            Attr.type_("button"),
                            Attr.class(action_button_class(act.style)),
                            Attr.disabled(model.submitting),
                            Attr.data("workflow-outcome", act.outcome),
                            Attr.on_click(ClickAction(act.outcome)),
                        ],
                        [Html.text(act.label)],
                    )
                )
            Html.div([Attr.class("w-inline"), Attr.data("wf-actions", "interactive")], btns)
        }
    }

    view : Model -> Html.VNode(Msg)
    view = |model| match model.schema {
        Err(err_msg) => Html.div([Attr.class("w-card"), Attr.data("workflow-form", "error")], [
            Html.span([Attr.class("pill pill-warning")], [Html.text("Workflow Form")]),
            Html.p([Attr.class("text-muted")], [Html.text(err_msg)]),
        ])

        Ok(schema) => {
            kind_badge =
                if model.task_kind.is_empty() {
                    Html.none({})
                } else {
                    Html.span([Attr.class("pill pill-accent"), Attr.data("task-kind", model.task_kind)], [
                        Html.text(model.task_kind),
                    ])
                }

            readonly_badge =
                if model.read_only {
                    Html.span([Attr.class("pill pill-warning")], [Html.text("Read-Only")])
                } else {
                    Html.none({})
                }

            desc_node =
                if schema.description.is_empty() {
                    Html.none({})
                } else {
                    Html.p([Attr.class("text-muted")], [Html.text(schema.description)])
                }

            notice_node =
                if model.notice.is_empty() {
                    Html.none({})
                } else {
                    Html.div([Attr.class("pill pill-success"), Attr.data("wf-notice", "ok")], [
                        Html.text(model.notice),
                    ])
                }

            err_node =
                if model.submit_error.is_empty() {
                    Html.none({})
                } else {
                    Html.div([Attr.class("portico-denied-note"), Attr.role("alert"), Attr.data("wf-error", "true")], [
                        Html.text(model.submit_error),
                    ])
                }

            field_nodes =
                schema.fields
                |> List.map(|f| render_field(model, f))

            id_badge_text =
                if model.mode == "start" {
                    model.def_id
                } else if model.mode == "endpoint" {
                    model.submit_url
                } else if model.mode == "preview" {
                    "dry-run"
                } else {
                    model.task_id
                }

            Html.div(
                [
                    Attr.class("w-card w-stack"),
                    Attr.data("workflow-form", PorticoWorkflow.schema_id_str(schema.id)),
                    Attr.data("form-mode", model.mode),
                    Attr.data("task-id", model.task_id),
                    Attr.data("def-id", model.def_id),
                ],
                [
                    Html.div([Attr.class("w-row")], [
                        Html.div([Attr.class("w-inline")], [
                            Html.h4([], [Html.text(if schema.title.is_empty() { "Workflow Task" } else { schema.title })]),
                            kind_badge,
                            readonly_badge,
                        ]),
                        Html.span([Attr.class("mono text-muted")], [Html.text(id_badge_text)]),
                    ]),
                    desc_node,
                    Html.div([Attr.class("w-stack")], field_nodes),
                    err_node,
                    notice_node,
                    render_actions(model),
                ],
            )
        }
    }
}

# Test 1: init decodes schema-json, initial-values-json, actions-json; invalid submission produces inline errors with zero network requests.
expect {
    schema_json = "{\"id\":\"access-v1\",\"title\":\"Access Approval\",\"description\":\"Approve dataset access\",\"fields\":[{\"key\":\"dataset\",\"label\":\"Dataset\",\"kind\":\"read_only_context\",\"value\":\"caspian.trades\"},{\"key\":\"notes\",\"label\":\"Review Notes\",\"kind\":\"text\",\"required\":true,\"min_len\":6,\"max_len\":200,\"multiline\":true},{\"key\":\"days\",\"label\":\"Days\",\"kind\":\"integer\",\"required\":true,\"min\":1,\"max\":30},{\"key\":\"tier\",\"label\":\"Tier\",\"kind\":\"single_select\",\"required\":true,\"options\":[{\"value\":\"read\",\"label\":\"Read Only\"},{\"value\":\"agg\",\"label\":\"Aggregate\"}]},{\"key\":\"attest\",\"label\":\"Compliance\",\"kind\":\"attestation\",\"required\":true,\"statement\":\"I verify peer approval.\"}]}"
    init_json = "{\"days\":30,\"tier\":\"read\"}"
    actions_json = "[{\"outcome\":\"approve\",\"label\":\"Approve\",\"style\":\"primary\",\"requires_valid_form\":true},{\"outcome\":\"reject\",\"label\":\"Reject\",\"style\":\"danger\",\"requires_valid_form\":false}]"
    (m0, init_cmds) = WorkflowForm.init([
        { name: "task-id", value: "TASK-401" },
        { name: "principal", value: "alice" },
        { name: "task-kind", value: "access_approval" },
        { name: "schema-json", value: schema_json },
        { name: "initial-values-json", value: init_json },
        { name: "actions-json", value: actions_json },
        { name: "read-only", value: "false" },
    ])
    (m1, invalid_cmds) = WorkflowForm.update(m0, ClickAction("approve"))
    errs = PorticoWorkflow.form_errors(m1.form_state)
    init_cmds.is_empty()
        and !m0.read_only
        and m0.actions.len() == 2
        and PorticoWorkflow.get_entry(m0.form_state, "days") == "30"
        and invalid_cmds.is_empty()
        and !m1.submitting
        and errs.len() == 2
        and !m1.submit_error.is_empty()
}

# Test 2: Validating and submitting a completed form transitions via FormState(Validated), emits POST effect, and dispatches workflow_task_submitted on SubmitOk.
expect {
    schema_json = "{\"id\":\"access-v1\",\"title\":\"Access Approval\",\"description\":\"Approve dataset access\",\"fields\":[{\"key\":\"notes\",\"label\":\"Review Notes\",\"kind\":\"text\",\"required\":true,\"min_len\":5,\"max_len\":200},{\"key\":\"days\",\"label\":\"Days\",\"kind\":\"integer\",\"required\":true,\"min\":1,\"max\":30},{\"key\":\"notify\",\"label\":\"Notify\",\"kind\":\"boolean\",\"true_label\":\"Yes\",\"false_label\":\"No\"},{\"key\":\"attest\",\"label\":\"Compliance\",\"kind\":\"attestation\",\"required\":true,\"statement\":\"Confirmed.\"}]}"
    actions_json = "[{\"outcome\":\"approve\",\"label\":\"Approve\",\"style\":\"primary\"}]"
    (m0, _) = WorkflowForm.init([
        { name: "task-id", value: "TASK-402" },
        { name: "principal", value: "alice" },
        { name: "task-kind", value: "access_approval" },
        { name: "schema-json", value: schema_json },
        { name: "actions-json", value: actions_json },
    ])
    (m1, _) = WorkflowForm.update(m0, FieldChanged("notes", "Peer reviewed and approved"))
    (m2, _) = WorkflowForm.update(m1, FieldChanged("days", "14"))
    (m3, _) = WorkflowForm.update(m2, FieldChanged("notify", "true"))
    (m4, _) = WorkflowForm.update(m3, FieldChanged("attest", "true"))
    (m5, submit_cmds) = WorkflowForm.update(m4, ClickAction("approve"))
    (m6, ok_cmds) = WorkflowForm.update(m5, SubmitOk("approve", "{\"ok\":true,\"message\":\"Task TASK-402 approved\"}"))
    dispatched_ok = match ok_cmds.get(0) {
        Ok(DispatchEvent(ev)) =>
            ev.name == "portico.event.v1.workflow_task_submitted"
                and ev.bubbles
                and ev.detail_json.contains("TASK-402")
                and ev.detail_json.contains("approve")
        _ => False
    }
    submit_cmds.len() == 1
        and m5.submitting
        and !m6.submitting
        and m6.submitted_outcome == "approve"
        and m6.notice == "Task TASK-402 approved"
        and ok_cmds.len() == 1
        and dispatched_ok
}

# Test 3: read-only mode disables edits and submissions, and view renders all field kinds cleanly.
expect {
    schema_json = "{\"id\":\"full-v1\",\"title\":\"Full Schema\",\"description\":\"All kinds\",\"fields\":[{\"key\":\"ctx\",\"label\":\"Context\",\"kind\":\"read_only_context\",\"value\":\"PROD\"},{\"key\":\"txt\",\"label\":\"Short Text\",\"kind\":\"text\"},{\"key\":\"ml\",\"label\":\"Long Text\",\"kind\":\"text\",\"multiline\":true},{\"key\":\"num\",\"label\":\"Count\",\"kind\":\"integer\"},{\"key\":\"dec\",\"label\":\"Rate\",\"kind\":\"decimal\"},{\"key\":\"flag\",\"label\":\"Active\",\"kind\":\"boolean\"},{\"key\":\"sel\",\"label\":\"Choice\",\"kind\":\"single_select\",\"options\":[{\"value\":\"a\",\"label\":\"A\"}]},{\"key\":\"msel\",\"label\":\"Tags\",\"kind\":\"multi_select\",\"options\":[{\"value\":\"x\",\"label\":\"X\"},{\"value\":\"y\",\"label\":\"Y\"}]},{\"key\":\"dt\",\"label\":\"When\",\"kind\":\"date_time\"},{\"key\":\"att\",\"label\":\"Signoff\",\"kind\":\"attestation\",\"statement\":\"I agree.\"}]}"
    actions_json = "[{\"outcome\":\"submit\",\"label\":\"Submit\",\"style\":\"primary\"}]"
    (m0, _) = WorkflowForm.init([
        { name: "task-id", value: "TASK-403" },
        { name: "principal", value: "bob" },
        { name: "schema-json", value: schema_json },
        { name: "actions-json", value: actions_json },
        { name: "read-only", value: "true" },
    ])
    (m1, edit_cmds) = WorkflowForm.update(m0, FieldChanged("txt", "should ignore"))
    (m2, click_cmds) = WorkflowForm.update(m1, ClickAction("submit"))
    (m3, _) = WorkflowForm.update(m2, AttrChanged("read-only", "false"))
    (m4, _) = WorkflowForm.update(m3, ToggleMultiOption("msel", "x"))
    (m5, _) = WorkflowForm.update(m4, ToggleMultiOption("msel", "y"))
    _ = WorkflowForm.view(m0)
    _ = WorkflowForm.view(m5)
    m0.read_only
        and PorticoWorkflow.get_entry(m1.form_state, "txt") == ""
        and edit_cmds.is_empty()
        and click_cmds.is_empty()
        and !m3.read_only
        and PorticoWorkflow.get_entry(m5.form_state, "msel") == "x,y"
}

# Test 4: SubmitErr clears submitting state and sets submit_error; dynamic schema-json / initial-values-json attribute updates rebuild form state.
expect {
    (m0, _) = WorkflowForm.init([{ name: "task-id", value: "TASK-404" }, { name: "principal", value: "carol" }])
    schema_v2 = "{\"id\":\"policy-v2\",\"title\":\"Policy Signoff\",\"description\":\"Sign off policy change\",\"fields\":[{\"key\":\"reason\",\"label\":\"Reason\",\"kind\":\"text\",\"required\":true,\"min_len\":3}]}"
    (m1, _) = WorkflowForm.update(m0, AttrChanged("schema-json", schema_v2))
    (m2, _) = WorkflowForm.update(m1, AttrChanged("initial-values-json", "{\"reason\":\"Quarterly review\"}"))
    (m3, cmds) = WorkflowForm.update(m2, ClickAction("signoff"))
    (m4, err_cmds) = WorkflowForm.update(m3, SubmitErr("403 Forbidden"))
    cmds.len() == 1
        and m3.submitting
        and !m4.submitting
        and err_cmds.is_empty()
        and m4.submit_error.contains("403 Forbidden")
}

# Test 5: Unified mode="start" with Phase 1 Typed ADTs (TaxonomyScope + CertificationPeriod + SlaScope) hydrates, cascades, validates, and emits workflow_started.
expect {
    schema_json = "{\"id\":\"domain_cert_start\",\"title\":\"Start Domain SLA Certification\",\"description\":\"Quarterly domain SLA attestation\",\"fields\":[{\"key\":\"domain_name\",\"label\":\"Domain / Sub-Domain\",\"kind\":\"taxonomy_scope\",\"required\":true,\"constraint\":\"domain_or_sub_domain\"},{\"key\":\"period\",\"label\":\"Certification Period\",\"kind\":\"certification_period\",\"required\":true,\"min_year\":2024,\"max_year\":2030,\"default_current\":true},{\"key\":\"scope_notes\",\"label\":\"Certification Scope\",\"kind\":\"sla_scope\",\"required\":true,\"source_scope_field\":\"domain_name\",\"allow_notes\":true}]}"
    (m0, init_cmds) = WorkflowForm.init([
        { name: "mode", value: "start" },
        { name: "def-id", value: "domain_sla_attestation" },
        { name: "principal", value: "alice" },
        { name: "schema-json", value: schema_json },
    ])
    tax_json = "{\"ok\":true,\"domains\":[{\"id\":\"ig\",\"code\":\"IG\",\"name\":\"Investment Group (IG)\",\"owners\":\"Alice Chen\",\"asset_count\":4,\"sub_domains\":[{\"id\":\"ig_market_execution_analytics\",\"domain_id\":\"ig\",\"name\":\"Market & Execution Analytics\",\"stewards\":\"Elena Vance\",\"smes\":\"Marcus Sterling\",\"asset_count\":2,\"dq_pct\":98,\"tone\":\"healthy\"}]}]}"
    (m1, _) = WorkflowForm.update(m0, FetchOk("taxonomy", tax_json))
    (m2, cascade_cmds) = WorkflowForm.update(m1, SelectTaxonomyScope("domain_name", "domain:ig", "Investment Group (IG)"))
    sla_json = "{\"ok\":true,\"domain_id\":\"ig\",\"items\":[{\"asset_kind\":\"dataset\",\"asset_id\":\"caspian.trades\",\"name\":\"Caspian Equity Trades\",\"sub_domain\":\"Market & Execution Analytics\",\"classification\":\"CONFIDENTIAL\",\"dq_score\":98,\"status\":\"production\",\"freshness\":\"2m ago\",\"sla_dimensions\":[{\"key\":\"freshness\",\"label\":\"Freshness\",\"target\":\"<= 5m\",\"observed\":\"2m ago\",\"status\":\"pass\"},{\"key\":\"completeness\",\"label\":\"Completeness\",\"target\":\">= 97%\",\"observed\":\"98%\",\"status\":\"pass\"}]}]}"
    (m3, _) = WorkflowForm.update(m2, FetchOk("sla:ig|", sla_json))
    (m4, _) = WorkflowForm.update(m3, SelectPeriodQuarter("period", "Q3"))
    (m5, _) = WorkflowForm.update(m4, SlaSelectAll("scope_notes"))
    (m6, _) = WorkflowForm.update(m5, SlaNotesChanged("scope_notes", "Q3 audit pass"))
    _ = WorkflowForm.view(m6)
    (m7, submit_cmds) = WorkflowForm.update(m6, ClickAction("start"))
    (m8, ok_cmds) = WorkflowForm.update(m7, SubmitOk("start", "{\"ok\":true,\"instance_id\":\"wf-domain_sla_attestation-000099\",\"message\":\"Started Domain SLA Certification\"}"))
    started_ok = match ok_cmds.get(0) {
        Ok(DispatchEvent(ev)) =>
            ev.name == "portico.event.v1.workflow_started"
                and ev.bubbles
                and ev.detail_json.contains("wf-domain_sla_attestation-000099")
                and ev.detail_json.contains("domain_sla_attestation")
        _ => False
    }
    init_cmds.len() == 1
        and PorticoWorkflow.get_entry(m0.form_state, "period") == "2026-Q4"
        and m1.taxonomy_domains.len() == 1
        and cascade_cmds.len() == 1
        and m3.sla_scope_items.len() == 1
        and PorticoWorkflow.get_entry(m4.form_state, "period") == "2026-Q3"
        and PorticoWorkflow.get_entry(m6.form_state, "scope_notes") == "dataset|caspian.trades|freshness+completeness||Q3 audit pass"
        and submit_cmds.len() == 1
        and m7.submitting
        and !m8.submitting
        and started_ok
}

# Test 6: Phase 2 Typed ADTs — EntityRef cascades to SchemaTarget, Classification SoD + BoundedMeasure presets.
expect {
    schema_json = "{\"id\":\"schema_change_start\",\"title\":\"Propose Schema Change\",\"description\":\"Phase 2 test\",\"fields\":[{\"key\":\"dataset\",\"label\":\"Dataset\",\"kind\":\"entity_ref\",\"required\":true,\"allowed_kinds\":[\"dataset\"]},{\"key\":\"column_name\",\"label\":\"Column\",\"kind\":\"schema_target\",\"required\":true,\"parent_entity_field\":\"dataset\",\"allowed_kinds\":[\"column\"],\"allow_custom\":true},{\"key\":\"classification\",\"label\":\"Classification\",\"kind\":\"classification\",\"required\":true,\"allowed_tiers\":[\"INTERNAL\",\"CONFIDENTIAL\"],\"show_sod_impact\":true},{\"key\":\"ttl_days\",\"label\":\"TTL\",\"kind\":\"bounded_measure\",\"required\":true,\"measure_kind\":\"duration_days\",\"min\":1,\"max\":365,\"presets\":[7,30,90]}]}"
    (m0, init_cmds) = WorkflowForm.init([
        { name: "mode", value: "start" },
        { name: "def-id", value: "schema_change_review" },
        { name: "principal", value: "priya" },
        { name: "schema-json", value: schema_json },
    ])
    ents_json = "{\"ok\":true,\"items\":[{\"entity_kind\":\"dataset\",\"id\":\"caspian.trades\",\"name\":\"Caspian Equities Trades\",\"domain\":\"Investment Group (IG)\",\"classification\":\"CONFIDENTIAL\",\"dq_score\":99,\"subtitle\":\"IG · 8 cols\"}]}"
    (m1, _) = WorkflowForm.update(m0, FetchOk("entities", ents_json))
    (m2, cascade_cmds) = WorkflowForm.update(m1, SelectEntityRef("dataset", "caspian.trades"))
    cols_json = "{\"ok\":true,\"items\":[{\"target_kind\":\"column\",\"id\":\"fee_bps\",\"name\":\"fee_bps\",\"data_type\":\"DECIMAL(10,4)\",\"classification\":\"CONFIDENTIAL\",\"cls_policy\":\"CLS Masked\",\"detail\":\"Execution Fee · nulls 0.0%\"}]}"
    (m3, _) = WorkflowForm.update(m2, FetchOk("schema:caspian.trades|column", cols_json))
    (m4, _) = WorkflowForm.update(m3, SelectSchemaTarget("column_name", "fee_bps"))
    (m5, _) = WorkflowForm.update(m4, SelectClassification("classification", "CONFIDENTIAL"))
    (m6, _) = WorkflowForm.update(m5, SelectMeasurePreset("ttl_days", "30"))
    _ = WorkflowForm.view(m6)
    (m7, submit_cmds) = WorkflowForm.update(m6, ClickAction("start"))
    init_cmds.len() == 1
        and m1.entities.len() == 1
        and cascade_cmds.len() == 1
        and m3.schema_targets.len() == 1
        and PorticoWorkflow.get_entry(m6.form_state, "dataset") == "caspian.trades"
        and PorticoWorkflow.get_entry(m6.form_state, "column_name") == "fee_bps"
        and PorticoWorkflow.get_entry(m6.form_state, "classification") == "CONFIDENTIAL"
        and PorticoWorkflow.get_entry(m6.form_state, "ttl_days") == "30"
        and submit_cmds.len() == 1
        and m7.submitting
}

# Test 7: Phase 3 Typed ADTs — SlaTarget auto-weakened sync, SemVer bump, DelegationRef auto-link, and progressive disclosure visible_when.
expect {
    schema_json = "{\"id\":\"p3_test\",\"title\":\"Phase 3 Test\",\"description\":\"SLA + SemVer + Conditional\",\"fields\":[{\"key\":\"sla_property\",\"label\":\"SLA Property\",\"kind\":\"single_select\",\"required\":true,\"options\":[{\"value\":\"freshness\",\"label\":\"Freshness\"}]},{\"key\":\"current_value\",\"label\":\"Current\",\"kind\":\"sla_target\",\"required\":true},{\"key\":\"proposed_value\",\"label\":\"Proposed\",\"kind\":\"sla_target\",\"required\":true,\"property_field\":\"sla_property\",\"compare_against_field\":\"current_value\",\"sync_weakened_field\":\"weakened\"},{\"key\":\"weakened\",\"label\":\"Weakened\",\"kind\":\"boolean\"},{\"key\":\"version\",\"label\":\"Version\",\"kind\":\"semver\",\"required\":true},{\"key\":\"trigger_branch\",\"label\":\"Enable Branch\",\"kind\":\"boolean\"},{\"key\":\"branch_note\",\"label\":\"Branch Note\",\"kind\":\"text\",\"required\":true,\"min_len\":5,\"visible_when\":{\"field\":\"trigger_branch\",\"equals\":\"true\",\"branch_label\":\"Extra Branch\"}}]}"
    (m0, _) = WorkflowForm.init([
        { name: "mode", value: "start" },
        { name: "def-id", value: "sla_change_approval" },
        { name: "principal", value: "alice" },
        { name: "schema-json", value: schema_json },
    ])
    (m1, _) = WorkflowForm.update(m0, FieldChanged("sla_property", "freshness"))
    (m2, _) = WorkflowForm.update(m1, SlaTargetChanged("current_value", "15 minutes"))
    (m3, _) = WorkflowForm.update(m2, SlaTargetChanged("proposed_value", "30 minutes"))
    (m4, _) = WorkflowForm.update(m3, BumpSemVer("version", "minor"))
    _ = WorkflowForm.view(m4)
    # trigger_branch is false -> hidden required `branch_note` is skipped and form validates cleanly!
    (m5, submit_cmds) = WorkflowForm.update(m4, ClickAction("start"))
    PorticoWorkflow.get_entry(m3.form_state, "weakened") == "true"
        and PorticoWorkflow.get_entry(m4.form_state, "version") == "1.1.0"
        and submit_cmds.len() == 1
        and m5.submitting
}

# Test 8: Phase 4 Universal Endpoint Mode — validates Typed ADTs, POSTs flat JSON object, dispatches custom success-event.
expect {
    schema_json = "{\"id\":\"catalog_register_v1\",\"title\":\"Register Governed Data Asset\",\"description\":\"Typed ADT Catalog Registration\",\"fields\":[{\"key\":\"id\",\"label\":\"Asset ID\",\"kind\":\"text\",\"required\":true,\"min_len\":3,\"max_len\":64},{\"key\":\"name\",\"label\":\"Display Name\",\"kind\":\"text\",\"required\":true,\"min_len\":2,\"max_len\":120},{\"key\":\"taxonomy_scope\",\"label\":\"Domain / Sub-Domain\",\"kind\":\"taxonomy_scope\",\"required\":true,\"select_level\":\"DomainOrSubDomain\"},{\"key\":\"classification\",\"label\":\"Classification\",\"kind\":\"classification\",\"required\":true,\"show_sod_impact\":true}]}"
    (m0, init_cmds) = WorkflowForm.init([
        { name: "mode", value: "endpoint" },
        { name: "submit-url", value: "/api/catalog/assets" },
        { name: "success-event", value: "portico.event.v1.catalog_asset_registered" },
        { name: "submit-label", value: "Register Asset" },
        { name: "principal", value: "alice" },
        { name: "schema-json", value: schema_json },
    ])
    # Invalid submit produces inline errors and zero network commands.
    (m_bad, bad_cmds) = WorkflowForm.update(m0, ClickAction("submit"))
    # Fill valid typed fields and submit.
    (m1, _) = WorkflowForm.update(m0, FieldChanged("id", "quant.alpha_signals"))
    (m2, _) = WorkflowForm.update(m1, FieldChanged("name", "Intraday Alpha Signals"))
    (m3, _) = WorkflowForm.update(m2, SelectTaxonomyScope("taxonomy_scope", "ig", "ig_equities"))
    (m4, _) = WorkflowForm.update(m3, SelectClassification("classification", "CONFIDENTIAL"))
    _ = WorkflowForm.view(m4)
    (m5, ok_cmds) = WorkflowForm.update(m4, ClickAction("submit"))
    (m6, done_cmds) = WorkflowForm.update(m5, SubmitOk("submit", "{\"ok\":true,\"detail_route\":\"/catalog/quant.alpha_signals\",\"message\":\"Registered quant.alpha_signals\"}"))
    init_cmds.len() == 1
        and bad_cmds.is_empty()
        and !m_bad.submit_error.is_empty()
        and ok_cmds.len() == 1
        and m5.submitting
        and !m6.submitting
        and m6.notice == "Registered quant.alpha_signals"
        and done_cmds.len() == 1
}

# Test 9: Interactive Playground Preview Mode — validates Typed ADTs and dispatches canonical JSON with zero network calls.
expect {
    schema_json = "{\"id\":\"pg_preview_v1\",\"title\":\"Playground Preview\",\"description\":\"Dry-run test\",\"fields\":[{\"key\":\"version\",\"label\":\"Version\",\"kind\":\"semver\",\"required\":true},{\"key\":\"tier\",\"label\":\"Tier\",\"kind\":\"classification\",\"required\":true,\"show_sod_impact\":true}]}"
    (m0, _) = WorkflowForm.init([
        { name: "mode", value: "preview" },
        { name: "principal", value: "sam" },
        { name: "schema-json", value: schema_json },
    ])
    (m_bad, bad_cmds) = WorkflowForm.update(m0, ClickAction("preview"))
    (m1, _) = WorkflowForm.update(m0, BumpSemVer("version", "patch"))
    (m2, _) = WorkflowForm.update(m1, SelectClassification("tier", "CONFIDENTIAL"))
    (m3, ok_cmds) = WorkflowForm.update(m2, ClickAction("preview"))
    bad_cmds.is_empty()
        and !m_bad.submit_error.is_empty()
        and !m3.submitting
        and m3.submit_error.is_empty()
        and m3.notice.contains("dry-run")
        and ok_cmds.len() == 1
}
