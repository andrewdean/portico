# Pure Roc 0.1.0 Canonical Domain Form ADTs (`FormTypes`)
# Single source of truth for constrained workflow & portal form value types:
# - `CertificationPeriod := [CertificationPeriod(CalendarYear, Quarter)]` (1000 <= year <= 9999, Q1..Q4)
# - `TaxonomyScope := [Domain(Str), SubDomain({ domain_id : Str, sub_domain_id : Str })]`
# - `CertificationScope := { items : List(ScopedSlaTarget), notes : Str }`
# Transpiled via `roc-forge` to BOTH zero-dependency Rust (`crates/portico-core/src/generated/form_types.rs`)
# and browser ESM (`examples/portico-portal/static/gen/`) so client and server share identical invariants.

FormTypes :: {}.{
    # --- Named Validation Constants ---
    min_calendar_year : U16
    min_calendar_year = 1000.U16

    max_calendar_year : U16
    max_calendar_year = 9999.U16

    max_taxonomy_id_bytes : U64
    max_taxonomy_id_bytes = 64.U64

    max_scope_notes_bytes : U64
    max_scope_notes_bytes = 500.U64

    max_entity_id_bytes : U64
    max_entity_id_bytes = 160.U64

    max_percentage : U64
    max_percentage = 100.U64

    ascii_dot : U8
    ascii_dot = 46.U8
    ascii_slash : U8
    ascii_slash = 47.U8
    ascii_colon : U8
    ascii_colon = 58.U8

    ascii_zero : U8
    ascii_zero = 48.U8
    ascii_nine : U8
    ascii_nine = 57.U8
    ascii_upper_a : U8
    ascii_upper_a = 65.U8
    ascii_upper_z : U8
    ascii_upper_z = 90.U8
    ascii_lower_a : U8
    ascii_lower_a = 97.U8
    ascii_lower_z : U8
    ascii_lower_z = 122.U8
    ascii_dash : U8
    ascii_dash = 45.U8
    ascii_underscore : U8
    ascii_underscore = 95.U8
    ascii_quote : U8
    ascii_quote = 34.U8
    ascii_backslash : U8
    ascii_backslash = 92.U8
    ascii_lf : U8
    ascii_lf = 10.U8
    ascii_cr : U8
    ascii_cr = 13.U8
    ascii_tab : U8
    ascii_tab = 9.U8
    ascii_case_offset : U8
    ascii_case_offset = 32.U8

    # --- 1. CertificationPeriod ADT ---

    CalendarYear := U16

    Quarter : [
        Q1,
        Q2,
        Q3,
        Q4,
    ]

    CertificationPeriod := [
        CertificationPeriod(CalendarYear, Quarter),
    ]

    # --- 2. TaxonomyScope ADT ---

    TaxonomySelectConstraint : [
        DomainOnly,
        SubDomainOnly,
        DomainOrSubDomain,
    ]

    TaxonomyScope := [
        Domain(Str),
        SubDomain({ domain_id : Str, sub_domain_id : Str }),
    ]

    # --- 3. CertificationScope ADT ---

    SlaDimension : [
        Freshness,
        Completeness,
        Availability,
        Latency,
        ContractAlignment,
        ClsCoverage,
    ]

    ScopedSlaTarget : {
        asset_kind : Str,
        asset_id : Str,
        slas : List(SlaDimension),
    }

    # --- 4. AssetRef (Entity Reference) ADT ---

    EntityRefKind : [
        Dataset,
        DataProduct,
        Contract,
        SemanticModel,
    ]

    AssetRef := [
        DatasetRef(Str),
        DataProductRef(Str),
        ContractRef(Str),
        SemanticModelRef(Str),
    ]

    # --- 5. SchemaTarget (Physical Column / Semantic Metric / Entity) ADT ---

    SchemaTargetKind : [
        PhysicalColumn,
        SemanticMetric,
        SemanticEntity,
    ]

    SchemaTarget := [
        PhysicalColumnTarget(Str),
        SemanticMetricTarget(Str),
        SemanticEntityTarget(Str),
    ]

    # --- 6. DataClassification ADT ---

    DataClassification : [
        Public,
        Internal,
        Confidential,
        Restricted,
    ]

    # --- 7. BoundedMeasure ADT ---

    MeasureKind : [
        Percentage,
        DurationDays,
        DurationHours,
        KAnonymity,
    ]

    BoundedMeasure := [
        PercentageVal(U64),
        DurationDaysVal(U64),
        DurationHoursVal(U64),
        KAnonymityVal(U64),
    ]

    # --- 8. SlaTarget & Deterministic Weakening Engine ---

    TimeUnit : [
        Milliseconds,
        Seconds,
        Minutes,
        Hours,
        Days,
    ]

    SlaMeasurement : [
        Duration({ value : U64, unit : TimeUnit }),
        PercentageBps(U64),
    ]

    SlaTargetValue := {
        measurement : SlaMeasurement,
        display : Str,
    }

    # --- 9. SemVer ADT ---

    SemVerValue := {
        major : U64,
        minor : U64,
        patch : U64,
        pre : Str,
        has_v_prefix : Bool,
    }

    # --- 10. PartitionKey ADT ---

    PartitionKey := [
        Venue(Str),
        DatePartition(Str),
        CustomPartition(Str),
    ]

    # --- 11. SliceRef & DelegationRef ADTs ---

    SliceRef := Str
    DelegationRef := Str

    CertificationScope := {
        items : List(ScopedSlaTarget),
        notes : Str,
    }

    # --- String & JSON Helpers ---

    ascii_lower : Str -> Str
    ascii_lower = |input| {
        bytes =
            input.to_utf8()
            |> List.map(|b|
                if b >= ascii_upper_a and b <= ascii_upper_z {
                    b + ascii_case_offset
                } else {
                    b
                }
            )
        match Str.from_utf8(bytes) {
            Ok(s) => s
            Err(_) => input
        }
    }

    escape_json_str : Str -> Str
    escape_json_str = |raw| {
        var $out = ""
        for b in raw.to_utf8() {
            if b == ascii_quote {
                $out = "${$out}\\\""
            } else if b == ascii_backslash {
                $out = "${$out}\\\\"
            } else if b == ascii_lf {
                $out = "${$out}\\n"
            } else if b == ascii_cr {
                $out = "${$out}\\r"
            } else if b == ascii_tab {
                $out = "${$out}\\t"
            } else {
                ch = match Str.from_utf8([b]) { Ok(s) => s, Err(_) => "" }
                $out = "${$out}${ch}"
            }
        }
        $out
    }

    parse_u16_four_digits : Str -> Try(U16, Str)
    parse_u16_four_digits = |raw| {
        s = raw.trim()
        bytes = s.to_utf8()
        if bytes.len() != 4.U64 {
            Err("Calendar year must be a 4-digit year between 1000 and 9999")
        } else {
            var $acc = 0.U16
            var $ok = True
            for b in bytes {
                if b >= ascii_zero and b <= ascii_nine {
                    $acc = $acc * 10.U16 + (b - ascii_zero).to_u16()
                } else {
                    $ok = False
                    break
                }
            }
            if !$ok {
                Err("Calendar year must contain digits only")
            } else {
                Ok($acc)
            }
        }
    }

    # --- CertificationPeriod Constructors, Parsers & Codecs ---

    parse_calendar_year : U16 -> Try(CalendarYear, Str)
    parse_calendar_year = |year|
        if year >= min_calendar_year and year <= max_calendar_year {
            Ok(CalendarYear.(year))
        } else {
            Err("Calendar year must be between 1000 and 9999")
        }

    parse_calendar_year_str : Str -> Try(CalendarYear, Str)
    parse_calendar_year_str = |raw|
        match parse_u16_four_digits(raw) {
            Ok(y) => parse_calendar_year(y)
            Err(e) => Err(e)
        }

    calendar_year_value : CalendarYear -> U16
    calendar_year_value = |CalendarYear.(y)| y

    parse_quarter : Str -> Try(Quarter, Str)
    parse_quarter = |raw| match ascii_lower(raw.trim()) {
        "q1" | "1" => Ok(Q1)
        "q2" | "2" => Ok(Q2)
        "q3" | "3" => Ok(Q3)
        "q4" | "4" => Ok(Q4)
        _ => Err("Quarter must be Q1, Q2, Q3, or Q4")
    }

    quarter_to_str : Quarter -> Str
    quarter_to_str = |q| match q {
        Q1 => "Q1"
        Q2 => "Q2"
        Q3 => "Q3"
        Q4 => "Q4"
    }

    quarter_months_label : Quarter -> Str
    quarter_months_label = |q| match q {
        Q1 => "Jan-Mar"
        Q2 => "Apr-Jun"
        Q3 => "Jul-Sep"
        Q4 => "Oct-Dec"
    }

    make_period : CalendarYear, Quarter -> CertificationPeriod
    make_period = |year, quarter| CertificationPeriod.(CertificationPeriod(year, quarter))

    period_year : CertificationPeriod -> CalendarYear
    period_year = |CertificationPeriod.(CertificationPeriod(y, _))| y

    period_quarter : CertificationPeriod -> Quarter
    period_quarter = |CertificationPeriod.(CertificationPeriod(_, q))| q

    format_period : CertificationPeriod -> Str
    format_period = |CertificationPeriod.(CertificationPeriod(CalendarYear.(y), q))|
        "${y.to_str()}-${quarter_to_str(q)}"

    # Accepts "2026-Q4", "2026 Q4", "2026-q4", or "Q4-2026"
    parse_period_str : Str -> Try(CertificationPeriod, Str)
    parse_period_str = |raw| {
        cleaned = raw.trim()
        parts =
            if cleaned.contains("-") {
                cleaned.split_on("-")
            } else {
                cleaned.split_on(" ")
            }
            |> List.map(|p| p.trim())
            |> List.keep_if(|p| !p.is_empty())
        if parts.len() != 2.U64 {
            Err("Certification period must specify year and quarter (e.g. 2026-Q4)")
        } else {
            p0 = parts.get(0.U64) |> Try.ok_or("")
            p1 = parts.get(1.U64) |> Try.ok_or("")
            match (parse_calendar_year_str(p0), parse_quarter(p1)) {
                (Ok(y), Ok(q)) => Ok(CertificationPeriod.(CertificationPeriod(y, q)))
                _ => match (parse_quarter(p0), parse_calendar_year_str(p1)) {
                    (Ok(q), Ok(y)) => Ok(CertificationPeriod.(CertificationPeriod(y, q)))
                    _ => Err("Invalid certification period '${cleaned}' (expected YYYY-Q1..Q4 with 1000 <= year <= 9999)")
                }
            }
        }
    }

    period_to_json : CertificationPeriod -> Str
    period_to_json = |p| {
        y = calendar_year_value(period_year(p))
        q = quarter_to_str(period_quarter(p))
        lbl = format_period(p)
        "{\"year\":${y.to_str()},\"quarter\":\"${q}\",\"label\":\"${lbl}\"}"
    }

    # --- TaxonomyScope Constructors, Parsers & Codecs ---

    parse_taxonomy_constraint : Str -> TaxonomySelectConstraint
    parse_taxonomy_constraint = |raw| match ascii_lower(raw.trim()) {
        "domain_only" => DomainOnly
        "sub_domain_only" => SubDomainOnly
        _ => DomainOrSubDomain
    }

    taxonomy_constraint_to_str : TaxonomySelectConstraint -> Str
    taxonomy_constraint_to_str = |c| match c {
        DomainOnly => "domain_only"
        SubDomainOnly => "sub_domain_only"
        DomainOrSubDomain => "domain_or_sub_domain"
    }

    is_valid_taxonomy_id : Str -> Bool
    is_valid_taxonomy_id = |raw| {
        s = raw.trim()
        bytes = s.to_utf8()
        if bytes.is_empty() or bytes.len() > max_taxonomy_id_bytes {
            False
        } else {
            bytes
            |> List.all(|b|
                (b >= ascii_lower_a and b <= ascii_lower_z)
                    or (b >= ascii_zero and b <= ascii_nine)
                    or b == ascii_dash
                    or b == ascii_underscore
            )
        }
    }

    parse_taxonomy_scope : Str, Str, Str, TaxonomySelectConstraint -> Try(TaxonomyScope, Str)
    parse_taxonomy_scope = |level_raw, domain_raw, sub_raw, constraint| {
        level = ascii_lower(level_raw.trim())
        dom = ascii_lower(domain_raw.trim())
        sub = ascii_lower(sub_raw.trim())
        if !is_valid_taxonomy_id(dom) {
            Err("Invalid domain identifier '${domain_raw}'")
        } else if level == "domain" or (level.is_empty() and sub.is_empty()) {
            match constraint {
                SubDomainOnly => Err("A specific Sub-Domain must be selected")
                _ => Ok(TaxonomyScope.(Domain(dom)))
            }
        } else if level == "sub_domain" or level == "subdomain" or !sub.is_empty() {
            if !is_valid_taxonomy_id(sub) {
                Err("Invalid sub-domain identifier '${sub_raw}'")
            } else {
                match constraint {
                    DomainOnly => Err("Select a top-level Domain rather than a Sub-Domain")
                    _ => Ok(TaxonomyScope.(SubDomain({ domain_id: dom, sub_domain_id: sub })))
                }
            }
        } else {
            Err("Taxonomy scope level must be 'domain' or 'sub_domain'")
        }
    }

    format_taxonomy_scope_wire : TaxonomyScope -> Str
    format_taxonomy_scope_wire = |TaxonomyScope.(inner)| match inner {
        Domain(dom) => "domain:${dom}"
        SubDomain(rec) => "sub_domain:${rec.domain_id}:${rec.sub_domain_id}"
    }

    taxonomy_scope_domain_id : TaxonomyScope -> Str
    taxonomy_scope_domain_id = |TaxonomyScope.(inner)| match inner {
        Domain(dom) => dom
        SubDomain(rec) => rec.domain_id
    }

    taxonomy_scope_sub_domain_id : TaxonomyScope -> Str
    taxonomy_scope_sub_domain_id = |TaxonomyScope.(inner)| match inner {
        Domain(_) => ""
        SubDomain(rec) => rec.sub_domain_id
    }

    taxonomy_scope_level_str : TaxonomyScope -> Str
    taxonomy_scope_level_str = |TaxonomyScope.(inner)| match inner {
        Domain(_) => "domain"
        SubDomain(_) => "sub_domain"
    }

    parse_taxonomy_scope_wire : Str, TaxonomySelectConstraint -> Try(TaxonomyScope, Str)
    parse_taxonomy_scope_wire = |raw, constraint| {
        s = raw.trim()
        if s.is_empty() {
            Err("Please select a Domain or Sub-Domain")
        } else if s.starts_with("sub_domain:") {
            rest = s.drop_prefix("sub_domain:")
            parts = rest.split_on(":")
            dom = parts.get(0.U64) |> Try.ok_or("")
            sub = parts.get(1.U64) |> Try.ok_or("")
            parse_taxonomy_scope("sub_domain", dom, sub, constraint)
        } else if s.starts_with("domain:") {
            dom = s.drop_prefix("domain:")
            parse_taxonomy_scope("domain", dom, "", constraint)
        } else if s.contains("/") {
            parts = s.split_on("/")
            dom = parts.get(0.U64) |> Try.ok_or("")
            sub = parts.get(1.U64) |> Try.ok_or("")
            parse_taxonomy_scope("sub_domain", dom, sub, constraint)
        } else {
            parse_taxonomy_scope("domain", s, "", constraint)
        }
    }

    taxonomy_scope_to_json : TaxonomyScope, Str -> Str
    taxonomy_scope_to_json = |TaxonomyScope.(inner), label| match inner {
        Domain(dom) => {
            lbl = if label.trim().is_empty() { dom } else { label }
            "{\"level\":\"domain\",\"domain_id\":\"${escape_json_str(dom)}\",\"label\":\"${escape_json_str(lbl)}\"}"
        }
        SubDomain(rec) => {
            lbl = if label.trim().is_empty() { "${rec.domain_id} / ${rec.sub_domain_id}" } else { label }
            "{\"level\":\"sub_domain\",\"domain_id\":\"${escape_json_str(rec.domain_id)}\",\"sub_domain_id\":\"${escape_json_str(rec.sub_domain_id)}\",\"label\":\"${escape_json_str(lbl)}\"}"
        }
    }

    # --- CertificationScope (Cascading Assets + SLA Dimensions) ---

    parse_sla_dimension : Str -> Try(SlaDimension, Str)
    parse_sla_dimension = |raw| match ascii_lower(raw.trim()) {
        "freshness" => Ok(Freshness)
        "completeness" => Ok(Completeness)
        "availability" => Ok(Availability)
        "latency" => Ok(Latency)
        "contract_alignment" | "contract" => Ok(ContractAlignment)
        "cls_coverage" | "cls" => Ok(ClsCoverage)
        _ => Err("Unknown SLA dimension '${raw}'")
    }

    sla_dimension_to_str : SlaDimension -> Str
    sla_dimension_to_str = |d| match d {
        Freshness => "freshness"
        Completeness => "completeness"
        Availability => "availability"
        Latency => "latency"
        ContractAlignment => "contract_alignment"
        ClsCoverage => "cls_coverage"
    }

    sla_dimension_label : SlaDimension -> Str
    sla_dimension_label = |d| match d {
        Freshness => "Freshness"
        Completeness => "Completeness"
        Availability => "Availability"
        Latency => "Latency"
        ContractAlignment => "Contract Alignment"
        ClsCoverage => "CLS Coverage"
    }

    # Compact wire encoding for CertificationScope:
    # "<kind>|<asset_id>|<dim1>+<dim2>;<kind2>|<asset_id2>|<dim1>||<optional_notes>"
    parse_certification_scope_wire : Str -> Try(CertificationScope, Str)
    parse_certification_scope_wire = |raw| {
        s = raw.trim()
        if s.is_empty() {
            Err("Select at least one dataset or data product and its SLA dimensions")
        } else {
            split_notes = s.split_on("||")
            items_part = split_notes.get(0.U64) |> Try.ok_or("")
            notes_part = (split_notes.get(1.U64) |> Try.ok_or("")).trim()
            if notes_part.to_utf8().len() > max_scope_notes_bytes {
                Err("Additional scope notes must be at most 500 characters")
            } else {
                raw_items =
                    items_part.split_on(";")
                    |> List.map(|it| it.trim())
                    |> List.keep_if(|it| !it.is_empty())
                var $parsed = []
                var $err = ""
                for entry in raw_items {
                    cols = entry.split_on("|")
                    kind_raw = ascii_lower((cols.get(0.U64) |> Try.ok_or("dataset")).trim())
                    asset_id = (cols.get(1.U64) |> Try.ok_or("")).trim()
                    dims_raw = (cols.get(2.U64) |> Try.ok_or("")).trim()
                    kind_norm = if kind_raw == "product" or kind_raw == "data_product" { "product" } else { "dataset" }
                    if asset_id.is_empty() {
                        $err = "Certification scope entry is missing an asset identifier"
                        break
                    }
                    var $dims = []
                    for d_raw in dims_raw.split_on("+") {
                        d_trim = d_raw.trim()
                        if !d_trim.is_empty() {
                            match parse_sla_dimension(d_trim) {
                                Ok(dim) => {
                                    $dims = $dims.append(dim)
                                }
                                Err(msg) => {
                                    $err = msg
                                    break
                                }
                            }
                        }
                    }
                    if !$err.is_empty() {
                        break
                    }
                    if $dims.is_empty() {
                        $err = "Select at least one SLA dimension for '${asset_id}'"
                        break
                    }
                    $parsed = $parsed.append({ asset_kind: kind_norm, asset_id, slas: $dims })
                }
                if !$err.is_empty() {
                    Err($err)
                } else if $parsed.is_empty() {
                    Err("Select at least one dataset or data product to include in this certification cycle")
                } else {
                    Ok(CertificationScope.({ items: $parsed, notes: notes_part }))
                }
            }
        }
    }

    format_certification_scope_wire : CertificationScope -> Str
    format_certification_scope_wire = |CertificationScope.(rec)| {
        encoded_items =
            rec.items
            |> List.map(|t| {
                dims = t.slas |> List.map(sla_dimension_to_str) |> Str.join_with("+")
                "${t.asset_kind}|${t.asset_id}|${dims}"
            })
            |> Str.join_with(";")
        if rec.notes.trim().is_empty() {
            encoded_items
        } else {
            "${encoded_items}||${rec.notes.trim()}"
        }
    }

    certification_scope_target_count : CertificationScope -> U64
    certification_scope_target_count = |CertificationScope.(rec)| rec.items.len()

    certification_scope_to_json : CertificationScope -> Str
    certification_scope_to_json = |CertificationScope.(rec)| {
        items_json =
            rec.items
            |> List.map(|t| {
                dims_json =
                    t.slas
                    |> List.map(|d| "\"${sla_dimension_to_str(d)}\"")
                    |> Str.join_with(",")
                "{\"asset_kind\":\"${escape_json_str(t.asset_kind)}\",\"asset_id\":\"${escape_json_str(t.asset_id)}\",\"sla_dimensions\":[${dims_json}]}"
            })
            |> Str.join_with(",")
        summary = "${rec.items.len().to_str()} asset(s) in scope"
        "{\"targets\":[${items_json}],\"additional_notes\":\"${escape_json_str(rec.notes)}\",\"label\":\"${summary}\"}"
    }

    # --- AssetRef (Entity Reference) Parsers & Helpers ---

    parse_entity_ref_kind : Str -> Try(EntityRefKind, Str)
    parse_entity_ref_kind = |raw| match ascii_lower(raw.trim()) {
        "dataset" | "asset" => Ok(Dataset)
        "product" | "data_product" | "odps" => Ok(DataProduct)
        "contract" | "odcs" => Ok(Contract)
        "semantic_model" | "semantic" | "model" => Ok(SemanticModel)
        _ => Err("Unknown entity kind '${raw}'")
    }

    entity_ref_kind_to_str : EntityRefKind -> Str
    entity_ref_kind_to_str = |k| match k {
        Dataset => "dataset"
        DataProduct => "product"
        Contract => "contract"
        SemanticModel => "semantic_model"
    }

    is_valid_entity_id : Str -> Bool
    is_valid_entity_id = |raw| {
        s = raw.trim()
        bytes = s.to_utf8()
        if bytes.is_empty() or bytes.len() > max_entity_id_bytes {
            False
        } else {
            bytes
            |> List.all(|b|
                (b >= ascii_lower_a and b <= ascii_lower_z)
                    or (b >= ascii_upper_a and b <= ascii_upper_z)
                    or (b >= ascii_zero and b <= ascii_nine)
                    or b == ascii_dash
                    or b == ascii_underscore
                    or b == ascii_dot
                    or b == ascii_colon
                    or b == ascii_slash
            )
        }
    }

    infer_entity_kind : Str, List(EntityRefKind) -> EntityRefKind
    infer_entity_kind = |id, allowed| {
        low = ascii_lower(id.trim())
        if low.starts_with("urn:datacontract:") or low.starts_with("contract:") {
            Contract
        } else if low.starts_with("urn:odps:") or low.starts_with("urn:dataproduct:") {
            DataProduct
        } else if low.starts_with("urn:semantic:") or low.starts_with("semantic:") {
            SemanticModel
        } else {
            allowed.get(0.U64) |> Try.ok_or(Dataset)
        }
    }

    kind_allowed : EntityRefKind, List(EntityRefKind) -> Bool
    kind_allowed = |k, allowed|
        if allowed.is_empty() {
            True
        } else {
            k_str = entity_ref_kind_to_str(k)
            allowed |> List.any(|a| entity_ref_kind_to_str(a) == k_str)
        }

    parse_asset_ref : Str, List(EntityRefKind) -> Try(AssetRef, Str)
    parse_asset_ref = |raw, allowed| {
        s = raw.trim()
        if s.is_empty() {
            Err("Please select a governed asset or model")
        } else {
            (kind, id) =
                if s.starts_with("dataset:") {
                    (Dataset, s.drop_prefix("dataset:").trim())
                } else if s.starts_with("product:") {
                    (DataProduct, s.drop_prefix("product:").trim())
                } else if s.starts_with("contract:") {
                    (Contract, s.drop_prefix("contract:").trim())
                } else if s.starts_with("semantic_model:") {
                    (SemanticModel, s.drop_prefix("semantic_model:").trim())
                } else {
                    (infer_entity_kind(s, allowed), s)
                }
            if !is_valid_entity_id(id) {
                Err("Invalid asset identifier '${id}'")
            } else if !kind_allowed(kind, allowed) {
                Err("Asset kind '${entity_ref_kind_to_str(kind)}' is not permitted for this field")
            } else {
                match kind {
                    Dataset => Ok(AssetRef.(DatasetRef(id)))
                    DataProduct => Ok(AssetRef.(DataProductRef(id)))
                    Contract => Ok(AssetRef.(ContractRef(id)))
                    SemanticModel => Ok(AssetRef.(SemanticModelRef(id)))
                }
            }
        }
    }

    asset_ref_id : AssetRef -> Str
    asset_ref_id = |AssetRef.(inner)| match inner {
        DatasetRef(id) => id
        DataProductRef(id) => id
        ContractRef(id) => id
        SemanticModelRef(id) => id
    }

    asset_ref_kind_str : AssetRef -> Str
    asset_ref_kind_str = |AssetRef.(inner)| match inner {
        DatasetRef(_) => "dataset"
        DataProductRef(_) => "product"
        ContractRef(_) => "contract"
        SemanticModelRef(_) => "semantic_model"
    }

    # --- SchemaTarget (Physical Column / Semantic Metric / Entity) Parsers & Helpers ---

    parse_schema_target_kind : Str -> Try(SchemaTargetKind, Str)
    parse_schema_target_kind = |raw| match ascii_lower(raw.trim()) {
        "column" | "physical_column" => Ok(PhysicalColumn)
        "metric" | "semantic_metric" => Ok(SemanticMetric)
        "entity" | "semantic_entity" => Ok(SemanticEntity)
        _ => Err("Unknown schema target kind '${raw}'")
    }

    schema_target_kind_to_str : SchemaTargetKind -> Str
    schema_target_kind_to_str = |k| match k {
        PhysicalColumn => "column"
        SemanticMetric => "metric"
        SemanticEntity => "entity"
    }

    schema_kind_allowed : SchemaTargetKind, List(SchemaTargetKind) -> Bool
    schema_kind_allowed = |k, allowed|
        if allowed.is_empty() {
            True
        } else {
            k_str = schema_target_kind_to_str(k)
            allowed |> List.any(|a| schema_target_kind_to_str(a) == k_str)
        }

    parse_schema_target : Str, List(SchemaTargetKind) -> Try(SchemaTarget, Str)
    parse_schema_target = |raw, allowed| {
        s = raw.trim()
        if s.is_empty() {
            Err("Please select a column, metric, or entity")
        } else {
            default_kind = allowed.get(0.U64) |> Try.ok_or(PhysicalColumn)
            (kind, id) =
                if s.starts_with("column:") {
                    (PhysicalColumn, s.drop_prefix("column:").trim())
                } else if s.starts_with("metric:") {
                    (SemanticMetric, s.drop_prefix("metric:").trim())
                } else if s.starts_with("entity:") {
                    (SemanticEntity, s.drop_prefix("entity:").trim())
                } else {
                    (default_kind, s)
                }
            if !is_valid_entity_id(id) {
                Err("Invalid column or metric identifier '${id}'")
            } else if !schema_kind_allowed(kind, allowed) {
                Err("Target kind '${schema_target_kind_to_str(kind)}' is not permitted for this field")
            } else {
                match kind {
                    PhysicalColumn => Ok(SchemaTarget.(PhysicalColumnTarget(id)))
                    SemanticMetric => Ok(SchemaTarget.(SemanticMetricTarget(id)))
                    SemanticEntity => Ok(SchemaTarget.(SemanticEntityTarget(id)))
                }
            }
        }
    }

    schema_target_id : SchemaTarget -> Str
    schema_target_id = |SchemaTarget.(inner)| match inner {
        PhysicalColumnTarget(id) => id
        SemanticMetricTarget(id) => id
        SemanticEntityTarget(id) => id
    }

    schema_target_kind_str : SchemaTarget -> Str
    schema_target_kind_str = |SchemaTarget.(inner)| match inner {
        PhysicalColumnTarget(_) => "column"
        SemanticMetricTarget(_) => "metric"
        SemanticEntityTarget(_) => "entity"
    }

    # --- DataClassification Parsers & Governance Helpers ---

    parse_classification : Str -> Try(DataClassification, Str)
    parse_classification = |raw| match ascii_lower(raw.trim()) {
        "public" => Ok(Public)
        "internal" => Ok(Internal)
        "confidential" => Ok(Confidential)
        "restricted" => Ok(Restricted)
        _ => Err("Classification must be PUBLIC, INTERNAL, CONFIDENTIAL, or RESTRICTED")
    }

    classification_to_str : DataClassification -> Str
    classification_to_str = |c| match c {
        Public => "PUBLIC"
        Internal => "INTERNAL"
        Confidential => "CONFIDENTIAL"
        Restricted => "RESTRICTED"
    }

    classification_requires_sod : DataClassification -> Bool
    classification_requires_sod = |c| match c {
        Confidential | Restricted => True
        Public | Internal => False
    }

    classification_sod_note : DataClassification -> Str
    classification_sod_note = |c| match c {
        Public => "Open enterprise visibility — standard single-steward governance."
        Internal => "Internal tenant visibility — Steward single approval."
        Confidential => "High sensitivity — requires parallel Data Owner + Data Steward SoD sign-off and column-level masking."
        Restricted => "Regulatory restricted — requires Enterprise Data Governor SoD sign-off, CLS masking, and full audit trail."
    }

    # --- BoundedMeasure Parsers & Helpers ---

    parse_measure_kind : Str -> MeasureKind
    parse_measure_kind = |raw| match ascii_lower(raw.trim()) {
        "percentage" | "pct" => Percentage
        "duration_days" | "days" => DurationDays
        "duration_hours" | "hours" => DurationHours
        "k_anonymity" | "k" | "rows" => KAnonymity
        _ => Percentage
    }

    measure_kind_to_str : MeasureKind -> Str
    measure_kind_to_str = |k| match k {
        Percentage => "percentage"
        DurationDays => "duration_days"
        DurationHours => "duration_hours"
        KAnonymity => "k_anonymity"
    }

    measure_unit_label : MeasureKind -> Str
    measure_unit_label = |k| match k {
        Percentage => "%"
        DurationDays => "days"
        DurationHours => "hours"
        KAnonymity => "rows"
    }

    parse_bounded_measure : MeasureKind, U64, U64, U64 -> Try(BoundedMeasure, Str)
    parse_bounded_measure = |kind, val, min_v, max_v|
        if val < min_v {
            Err("Value must be at least ${min_v.to_str()} ${measure_unit_label(kind)}")
        } else if max_v > 0.U64 and val > max_v {
            Err("Value must be at most ${max_v.to_str()} ${measure_unit_label(kind)}")
        } else {
            match kind {
                Percentage =>
                    if val > max_percentage {
                        Err("Percentage must be between 0 and 100")
                    } else {
                        Ok(BoundedMeasure.(PercentageVal(val)))
                    }
                DurationDays =>
                    if val == 0.U64 {
                        Err("Duration must be at least 1 day")
                    } else {
                        Ok(BoundedMeasure.(DurationDaysVal(val)))
                    }
                DurationHours =>
                    if val == 0.U64 {
                        Err("Duration must be at least 1 hour")
                    } else {
                        Ok(BoundedMeasure.(DurationHoursVal(val)))
                    }
                KAnonymity => Ok(BoundedMeasure.(KAnonymityVal(val)))
            }
        }

    bounded_measure_value : BoundedMeasure -> U64
    bounded_measure_value = |BoundedMeasure.(inner)| match inner {
        PercentageVal(v) => v
        DurationDaysVal(v) => v
        DurationHoursVal(v) => v
        KAnonymityVal(v) => v
    }

    bounded_measure_tone : BoundedMeasure -> Str
    bounded_measure_tone = |BoundedMeasure.(inner)| match inner {
        PercentageVal(v) =>
            if v >= 97.U64 {
                "healthy"
            } else if v >= 93.U64 {
                "watch"
            } else {
                "critical"
            }
        DurationDaysVal(v) =>
            if v <= 90.U64 {
                "healthy"
            } else if v <= 180.U64 {
                "watch"
            } else {
                "critical"
            }
        DurationHoursVal(v) =>
            if v <= 168.U64 {
                "healthy"
            } else if v <= 360.U64 {
                "watch"
            } else {
                "critical"
            }
        KAnonymityVal(v) =>
            if v >= 20.U64 {
                "healthy"
            } else if v >= 5.U64 {
                "watch"
            } else {
                "critical"
            }
    }

    # --- SlaTarget & Pure Weakening Detection ---

    parse_u64_digits : Str -> Try(U64, Str)
    parse_u64_digits = |raw| {
        s = raw.trim()
        bytes = s.to_utf8()
        if bytes.is_empty() {
            Err("Expected a whole number")
        } else {
            var $acc = 0.U64
            var $ok = True
            for b in bytes {
                if b >= ascii_zero and b <= ascii_nine {
                    $acc = $acc * 10.U64 + (b - ascii_zero).to_u64()
                } else {
                    $ok = False
                    break
                }
            }
            if $ok { Ok($acc) } else { Err("Invalid integer '${s}'") }
        }
    }

    parse_pct_bps : Str -> Try(U64, Str)
    parse_pct_bps = |raw| {
        cleaned = raw.trim().drop_suffix("%").trim()
        parts = cleaned.split_on(".")
        whole_str = (parts.get(0.U64) |> Try.ok_or("")).trim()
        frac_str = (parts.get(1.U64) |> Try.ok_or("")).trim()
        match parse_u64_digits(whole_str) {
            Err(e) => Err(e)
            Ok(whole) => {
                if parts.len() > 2.U64 or whole > 100.U64 {
                    Err("Percentage must be between 0% and 100%")
                } else if frac_str.is_empty() {
                    Ok(whole * 100.U64)
                } else {
                    fbytes = frac_str.to_utf8()
                    d0 = match fbytes.get(0.U64) {
                        Ok(b) => if b >= ascii_zero and b <= ascii_nine { (b - ascii_zero).to_u64() } else { 99.U64 }
                        Err(_) => 0.U64
                    }
                    d1 = match fbytes.get(1.U64) {
                        Ok(b) => if b >= ascii_zero and b <= ascii_nine { (b - ascii_zero).to_u64() } else { 99.U64 }
                        Err(_) => 0.U64
                    }
                    if d0 > 9.U64 or d1 > 9.U64 {
                        Err("Invalid percentage decimal '${cleaned}'")
                    } else {
                        bps = whole * 100.U64 + d0 * 10.U64 + d1
                        if bps > 10000.U64 {
                            Err("Percentage must be <= 100.00%")
                        } else {
                            Ok(bps)
                        }
                    }
                }
            }
        }
    }

    parse_time_unit : Str -> Try(TimeUnit, Str)
    parse_time_unit = |raw| match ascii_lower(raw.trim()) {
        "ms" | "msec" | "millisecond" | "milliseconds" => Ok(Milliseconds)
        "s" | "sec" | "secs" | "second" | "seconds" => Ok(Seconds)
        "m" | "min" | "mins" | "minute" | "minutes" => Ok(Minutes)
        "h" | "hr" | "hrs" | "hour" | "hours" => Ok(Hours)
        "d" | "day" | "days" => Ok(Days)
        _ => Err("Unknown time unit '${raw}' (expected ms, s, minutes, hours, or days)")
    }

    time_unit_to_str : TimeUnit -> Str
    time_unit_to_str = |u| match u {
        Milliseconds => "ms"
        Seconds => "seconds"
        Minutes => "minutes"
        Hours => "hours"
        Days => "days"
    }

    duration_to_ms : U64, TimeUnit -> U64
    duration_to_ms = |v, u| match u {
        Milliseconds => v
        Seconds => v * 1000.U64
        Minutes => v * 60000.U64
        Hours => v * 3600000.U64
        Days => v * 86400000.U64
    }

    # Accepts e.g. "15 minutes", "500ms", "<= 5m", "99.95%", "24 hours", "30 days"
    parse_sla_target : Str -> Try(SlaTargetValue, Str)
    parse_sla_target = |raw| {
        s0 = raw.trim()
        s1 =
            if s0.starts_with("<=") {
                s0.drop_prefix("<=").trim()
            } else if s0.starts_with(">=") {
                s0.drop_prefix(">=").trim()
            } else if s0.starts_with("<") {
                s0.drop_prefix("<").trim()
            } else if s0.starts_with(">") {
                s0.drop_prefix(">").trim()
            } else {
                s0
            }
        if s1.is_empty() {
            Err("Enter an SLA target (e.g. '15 minutes', '250 ms', or '99.95%')")
        } else if s1.ends_with("%") {
            match parse_pct_bps(s1) {
                Ok(bps) => Ok(SlaTargetValue.({ measurement: PercentageBps(bps), display: s0 }))
                Err(e) => Err(e)
            }
        } else {
            # Split leading digits from trailing unit (with or without space)
            bytes = s1.to_utf8()
            var $num_bytes = []
            var $unit_bytes = []
            var $in_num = True
            for b in bytes {
                if $in_num and b >= ascii_zero and b <= ascii_nine {
                    $num_bytes = $num_bytes.append(b)
                } else {
                    $in_num = False
                    $unit_bytes = $unit_bytes.append(b)
                }
            }
            num_s = match Str.from_utf8($num_bytes) { Ok(v) => v, Err(_) => "" }
            unit_s = (match Str.from_utf8($unit_bytes) { Ok(v) => v, Err(_) => "" }).trim()
            match (parse_u64_digits(num_s), parse_time_unit(unit_s)) {
                (Ok(val), Ok(u)) =>
                    if val == 0.U64 {
                        Err("SLA duration must be greater than 0")
                    } else {
                        Ok(SlaTargetValue.({ measurement: Duration({ value: val, unit: u }), display: s0 }))
                    }
                _ => Err("Invalid SLA target '${raw}' (expected e.g. '15 minutes', '500 ms', '24 hours', or '99.95%')")
            }
        }
    }

    sla_target_display : SlaTargetValue -> Str
    sla_target_display = |SlaTargetValue.(rec)| rec.display

    sla_target_unit_str : SlaTargetValue -> Str
    sla_target_unit_str = |SlaTargetValue.(rec)| match rec.measurement {
        PercentageBps(_) => "%"
        Duration(d) => time_unit_to_str(d.unit)
    }

    # Pure weakening check:
    # - For freshness / latency: higher duration = weaker (e.g. 15 min -> 30 min = True).
    # - For availability / completeness: lower percentage = weaker (e.g. 99.95% -> 99.90% = True).
    # - For retention: lower duration = weaker (e.g. 365 days -> 90 days = True).
    is_sla_weakened : Str, SlaTargetValue, SlaTargetValue -> Try(Bool, Str)
    is_sla_weakened = |prop_raw, SlaTargetValue.(cur), SlaTargetValue.(prop)| {
        dim = ascii_lower(prop_raw.trim())
        match (cur.measurement, prop.measurement) {
            (Duration(c), Duration(p)) => {
                c_ms = duration_to_ms(c.value, c.unit)
                p_ms = duration_to_ms(p.value, p.unit)
                if dim == "retention" {
                    Ok(p_ms < c_ms)
                } else {
                    Ok(p_ms > c_ms)
                }
            }
            (PercentageBps(c_bps), PercentageBps(p_bps)) => Ok(p_bps < c_bps)
            _ => Err("Current and proposed SLA values must use comparable units (duration vs duration, or % vs %)")
        }
    }

    # --- SemVer Parser & Bump Helpers ---

    parse_semver : Str -> Try(SemVerValue, Str)
    parse_semver = |raw| {
        s0 = raw.trim()
        has_v = s0.starts_with("v") or s0.starts_with("V")
        s1 =
            if s0.starts_with("v") {
                s0.drop_prefix("v")
            } else if s0.starts_with("V") {
                s0.drop_prefix("V")
            } else {
                s0
            }
        if s1.is_empty() {
            Err("Semantic version is required (e.g. 1.2.0 or v0.9.0-rc2)")
        } else {
            dash_parts = s1.split_on("-")
            core = (dash_parts.get(0.U64) |> Try.ok_or("")).trim()
            pre =
                if dash_parts.len() > 1.U64 {
                    dash_parts |> List.drop_first(1.U64) |> Str.join_with("-")
                } else {
                    ""
                }
            nums = core.split_on(".")
            if nums.len() != 3.U64 {
                Err("Version '${raw}' must follow MAJOR.MINOR.PATCH (e.g. 1.2.0 or v0.9.0-rc2)")
            } else {
                m0 = parse_u64_digits(nums.get(0.U64) |> Try.ok_or(""))
                m1 = parse_u64_digits(nums.get(1.U64) |> Try.ok_or(""))
                m2 = parse_u64_digits(nums.get(2.U64) |> Try.ok_or(""))
                match (m0, m1, m2) {
                    (Ok(major), Ok(minor), Ok(patch)) =>
                        Ok(SemVerValue.({ major, minor, patch, pre, has_v_prefix: has_v }))
                    _ => Err("Version '${raw}' must have numeric MAJOR.MINOR.PATCH components")
                }
            }
        }
    }

    format_semver : SemVerValue -> Str
    format_semver = |SemVerValue.(v)| {
        pfx = if v.has_v_prefix { "v" } else { "" }
        suffix = if v.pre.trim().is_empty() { "" } else { "-${v.pre.trim()}" }
        "${pfx}${v.major.to_str()}.${v.minor.to_str()}.${v.patch.to_str()}${suffix}"
    }

    bump_semver : SemVerValue, Str -> SemVerValue
    bump_semver = |SemVerValue.(v), part| match ascii_lower(part.trim()) {
        "major" => SemVerValue.({ major: v.major + 1.U64, minor: 0.U64, patch: 0.U64, pre: "", has_v_prefix: v.has_v_prefix })
        "minor" => SemVerValue.({ major: v.major, minor: v.minor + 1.U64, patch: 0.U64, pre: "", has_v_prefix: v.has_v_prefix })
        "rc" => SemVerValue.({ ..v, pre: "rc1" })
        _ => SemVerValue.({ major: v.major, minor: v.minor, patch: v.patch + 1.U64, pre: "", has_v_prefix: v.has_v_prefix })
    }

    # --- PartitionKey, SliceRef & DelegationRef Parsers ---

    parse_partition_key : Str -> Try(PartitionKey, Str)
    parse_partition_key = |raw| {
        s = raw.trim()
        if s.to_utf8().len() < 2.U64 or s.to_utf8().len() > 64.U64 {
            Err("Partition or venue key must be between 2 and 64 characters")
        } else {
            up = ascii_lower(s)
            if up == "iex" or up == "nasdaq" or up == "nyse" or up == "bats" or up == "arca" or up == "cboe" or up == "edgx" {
                Ok(PartitionKey.(Venue(s)))
            } else if s.to_utf8().len() == 10.U64 and s.contains("-") {
                Ok(PartitionKey.(DatePartition(s)))
            } else {
                Ok(PartitionKey.(CustomPartition(s)))
            }
        }
    }

    partition_key_str : PartitionKey -> Str
    partition_key_str = |PartitionKey.(inner)| match inner {
        Venue(v) => v
        DatePartition(d) => d
        CustomPartition(c) => c
    }

    parse_slice_ref : Str -> Try(SliceRef, Str)
    parse_slice_ref = |raw| {
        s = ascii_lower(raw.trim())
        if !is_valid_taxonomy_id(s) or s.to_utf8().len() < 2.U64 {
            Err("Capability ID must be 2–64 lowercase letters, digits, hyphens, or underscores")
        } else {
            Ok(SliceRef.(s))
        }
    }

    slice_ref_str : SliceRef -> Str
    slice_ref_str = |SliceRef.(s)| s

    parse_delegation_ref : Str -> Try(DelegationRef, Str)
    parse_delegation_ref = |raw| {
        s = raw.trim()
        if !is_valid_entity_id(s) or s.to_utf8().len() < 3.U64 {
            Err("Identifier must be 3–160 valid identifier characters")
        } else {
            Ok(DelegationRef.(s))
        }
    }

    delegation_ref_str : DelegationRef -> Str
    delegation_ref_str = |DelegationRef.(s)| s

    # --- 13. Wave 1 Stewardship ADTs (Glossary, Metadata Review, DQ Incidents, Work Trackers) ---

    TermStatus : [
        TermProposed,
        TermInReview,
        TermApproved,
        TermDeprecated,
        TermSuperseded,
    ]

    TermScope : [
        EnterpriseCanonical,
        DomainScoped,
        SubDomainScoped,
    ]

    PhysicalBindingKind : [
        BindingDatasetColumn,
        BindingOdcsProperty,
        BindingSemanticMetric,
        BindingUcMetricView,
        BindingUnstructuredCollection,
    ]

    SuggestionStatus : [
        SuggestionPending,
        SuggestionAccepted,
        SuggestionRejected,
    ]

    DqIncidentSeverity : [
        SeverityP1Critical,
        SeverityP2High,
        SeverityP3Warning,
    ]

    DqIncidentStatus : [
        IncidentNew,
        IncidentTriaged,
        IncidentLinkedToWork,
        IncidentMitigated,
        IncidentVerifiedResolved,
    ]

    WorkTrackerProvider : [
        TrackerJira,
        TrackerServiceNow,
        TrackerWebhook,
    ]

    parse_term_status : Str -> Result(TermStatus, Str)
    parse_term_status = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "proposed" {
            Ok(TermProposed)
        } else if cleaned == "in_review" or cleaned == "in-review" {
            Ok(TermInReview)
        } else if cleaned == "approved" {
            Ok(TermApproved)
        } else if cleaned == "deprecated" {
            Ok(TermDeprecated)
        } else if cleaned == "superseded" {
            Ok(TermSuperseded)
        } else {
            Err("TermStatus must be proposed, in_review, approved, deprecated, or superseded")
        }
    }

    term_status_to_str : TermStatus -> Str
    term_status_to_str = |st|
        match st {
            TermProposed => "proposed"
            TermInReview => "in_review"
            TermApproved => "approved"
            TermDeprecated => "deprecated"
            TermSuperseded => "superseded"
        }

    parse_term_scope : Str -> Result(TermScope, Str)
    parse_term_scope = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "enterprise" or cleaned == "enterprise_canonical" {
            Ok(EnterpriseCanonical)
        } else if cleaned == "domain" or cleaned == "domain_scoped" {
            Ok(DomainScoped)
        } else if cleaned == "sub_domain" or cleaned == "sub-domain" or cleaned == "sub_domain_scoped" {
            Ok(SubDomainScoped)
        } else {
            Err("TermScope must be enterprise_canonical, domain_scoped, or sub_domain_scoped")
        }
    }

    term_scope_to_str : TermScope -> Str
    term_scope_to_str = |sc|
        match sc {
            EnterpriseCanonical => "enterprise_canonical"
            DomainScoped => "domain_scoped"
            SubDomainScoped => "sub_domain_scoped"
        }

    term_scope_requires_governor : TermScope -> Bool
    term_scope_requires_governor = |sc|
        match sc {
            EnterpriseCanonical => True
            DomainScoped => False
            SubDomainScoped => False
        }

    parse_physical_binding_kind : Str -> Result(PhysicalBindingKind, Str)
    parse_physical_binding_kind = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "dataset_column" or cleaned == "column" {
            Ok(BindingDatasetColumn)
        } else if cleaned == "odcs_property" or cleaned == "contract_property" {
            Ok(BindingOdcsProperty)
        } else if cleaned == "semantic_metric" or cleaned == "metric" {
            Ok(BindingSemanticMetric)
        } else if cleaned == "uc_metric_view" or cleaned == "metric_view" {
            Ok(BindingUcMetricView)
        } else if cleaned == "unstructured_collection" or cleaned == "unstructured" {
            Ok(BindingUnstructuredCollection)
        } else {
            Err("PhysicalBindingKind must be dataset_column, odcs_property, semantic_metric, uc_metric_view, or unstructured_collection")
        }
    }

    physical_binding_kind_to_str : PhysicalBindingKind -> Str
    physical_binding_kind_to_str = |k|
        match k {
            BindingDatasetColumn => "dataset_column"
            BindingOdcsProperty => "odcs_property"
            BindingSemanticMetric => "semantic_metric"
            BindingUcMetricView => "uc_metric_view"
            BindingUnstructuredCollection => "unstructured_collection"
        }

    parse_suggestion_status : Str -> Result(SuggestionStatus, Str)
    parse_suggestion_status = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "pending" {
            Ok(SuggestionPending)
        } else if cleaned == "accepted" or cleaned == "approved" {
            Ok(SuggestionAccepted)
        } else if cleaned == "rejected" or cleaned == "dismissed" {
            Ok(SuggestionRejected)
        } else {
            Err("SuggestionStatus must be pending, accepted, or rejected")
        }
    }

    suggestion_status_to_str : SuggestionStatus -> Str
    suggestion_status_to_str = |st|
        match st {
            SuggestionPending => "pending"
            SuggestionAccepted => "accepted"
            SuggestionRejected => "rejected"
        }

    parse_dq_severity : Str -> Result(DqIncidentSeverity, Str)
    parse_dq_severity = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "p1" or cleaned == "p1_critical" or cleaned == "critical" {
            Ok(SeverityP1Critical)
        } else if cleaned == "p2" or cleaned == "p2_high" or cleaned == "high" {
            Ok(SeverityP2High)
        } else if cleaned == "p3" or cleaned == "p3_warning" or cleaned == "warning" or cleaned == "medium" {
            Ok(SeverityP3Warning)
        } else {
            Err("DqIncidentSeverity must be p1_critical, p2_high, or p3_warning")
        }
    }

    dq_severity_to_str : DqIncidentSeverity -> Str
    dq_severity_to_str = |sev|
        match sev {
            SeverityP1Critical => "p1_critical"
            SeverityP2High => "p2_high"
            SeverityP3Warning => "p3_warning"
        }

    parse_dq_incident_status : Str -> Result(DqIncidentStatus, Str)
    parse_dq_incident_status = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "new" or cleaned == "open" {
            Ok(IncidentNew)
        } else if cleaned == "triaged" {
            Ok(IncidentTriaged)
        } else if cleaned == "linked" or cleaned == "linked_to_work" {
            Ok(IncidentLinkedToWork)
        } else if cleaned == "mitigated" {
            Ok(IncidentMitigated)
        } else if cleaned == "resolved" or cleaned == "verified_resolved" {
            Ok(IncidentVerifiedResolved)
        } else {
            Err("DqIncidentStatus must be new, triaged, linked_to_work, mitigated, or verified_resolved")
        }
    }

    dq_incident_status_to_str : DqIncidentStatus -> Str
    dq_incident_status_to_str = |st|
        match st {
            IncidentNew => "new"
            IncidentTriaged => "triaged"
            IncidentLinkedToWork => "linked_to_work"
            IncidentMitigated => "mitigated"
            IncidentVerifiedResolved => "verified_resolved"
        }

    parse_work_tracker_provider : Str -> Result(WorkTrackerProvider, Str)
    parse_work_tracker_provider = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "jira" {
            Ok(TrackerJira)
        } else if cleaned == "servicenow" or cleaned == "snow" {
            Ok(TrackerServiceNow)
        } else if cleaned == "webhook" or cleaned == "generic" {
            Ok(TrackerWebhook)
        } else {
            Err("WorkTrackerProvider must be jira, servicenow, or webhook")
        }
    }

    work_tracker_provider_to_str : WorkTrackerProvider -> Str
    work_tracker_provider_to_str = |p|
        match p {
            TrackerJira => "jira"
            TrackerServiceNow => "servicenow"
            TrackerWebhook => "webhook"
        }

    # --- 14. Wave 2-4 Stewardship ADTs (Demand, Cross-Domain, Compliance, Waivers) ---

    DemandCategory : [
        DemandNewDataset,
        DemandNewProduct,
        DemandAccessExpansion,
        DemandSchemaOrMetric,
        DemandCrossDomainFeed,
        DemandQualityOrSla,
        DemandAiEnablement,
    ]

    DemandStage : [
        StageIntake,
        StageTriaged,
        StagePrioritizedNow,
        StagePrioritizedNext,
        StagePrioritizedLater,
        StageInDelivery,
        StageDelivered,
        StageDeclined,
    ]

    PriorityTier : [
        P0Regulatory,
        P1High,
        P2Standard,
        P3Backlog,
    ]

    EffortTshirt : [
        EffortS,
        EffortM,
        EffortL,
        EffortXl,
    ]

    CommitmentStatus : [
        CommitRequested,
        CommitAccepted,
        CommitAtRisk,
        CommitFulfilled,
        CommitBreached,
        CommitRenegotiated,
    ]

    QuestionCategory : [
        QBusinessDefinition,
        QTechnicalCalculation,
        QPolicyOrAccess,
    ]

    QuestionStatus : [
        QuestionOpen,
        QuestionAnswered,
        QuestionPromotedToGlossary,
    ]

    MaturityLevel : [
        L1Initial,
        L2Managed,
        L3Defined,
        L4Governed,
        L5Optimizing,
    ]

    CompliancePillar : [
        PillarMetadata,
        PillarPrivacy,
        PillarRisk,
        PillarAi,
        PillarRetention,
        PillarClassification,
    ]

    WaiverStatus : [
        WaiverPending,
        WaiverApproved,
        WaiverDenied,
        WaiverExpired,
    ]

    parse_demand_category : Str -> Result(DemandCategory, Str)
    parse_demand_category = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "new_dataset" {
            Ok(DemandNewDataset)
        } else if cleaned == "new_product" {
            Ok(DemandNewProduct)
        } else if cleaned == "access_expansion" {
            Ok(DemandAccessExpansion)
        } else if cleaned == "schema_or_metric" {
            Ok(DemandSchemaOrMetric)
        } else if cleaned == "cross_domain_feed" {
            Ok(DemandCrossDomainFeed)
        } else if cleaned == "quality_or_sla" {
            Ok(DemandQualityOrSla)
        } else if cleaned == "ai_enablement" {
            Ok(DemandAiEnablement)
        } else {
            Err("Invalid DemandCategory")
        }
    }

    demand_category_to_str : DemandCategory -> Str
    demand_category_to_str = |c|
        match c {
            DemandNewDataset => "new_dataset"
            DemandNewProduct => "new_product"
            DemandAccessExpansion => "access_expansion"
            DemandSchemaOrMetric => "schema_or_metric"
            DemandCrossDomainFeed => "cross_domain_feed"
            DemandQualityOrSla => "quality_or_sla"
            DemandAiEnablement => "ai_enablement"
        }

    parse_demand_stage : Str -> Result(DemandStage, Str)
    parse_demand_stage = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "intake" {
            Ok(StageIntake)
        } else if cleaned == "triaged" {
            Ok(StageTriaged)
        } else if cleaned == "now" or cleaned == "prioritized_now" {
            Ok(StagePrioritizedNow)
        } else if cleaned == "next" or cleaned == "prioritized_next" {
            Ok(StagePrioritizedNext)
        } else if cleaned == "later" or cleaned == "prioritized_later" {
            Ok(StagePrioritizedLater)
        } else if cleaned == "in_delivery" {
            Ok(StageInDelivery)
        } else if cleaned == "delivered" {
            Ok(StageDelivered)
        } else if cleaned == "declined" {
            Ok(StageDeclined)
        } else {
            Err("Invalid DemandStage")
        }
    }

    demand_stage_to_str : DemandStage -> Str
    demand_stage_to_str = |s|
        match s {
            StageIntake => "intake"
            StageTriaged => "triaged"
            StagePrioritizedNow => "prioritized_now"
            StagePrioritizedNext => "prioritized_next"
            StagePrioritizedLater => "prioritized_later"
            StageInDelivery => "in_delivery"
            StageDelivered => "delivered"
            StageDeclined => "declined"
        }

    parse_priority_tier : Str -> Result(PriorityTier, Str)
    parse_priority_tier = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "p0" or cleaned == "p0_regulatory" or cleaned == "regulatory" {
            Ok(P0Regulatory)
        } else if cleaned == "p1" or cleaned == "p1_high" or cleaned == "high" {
            Ok(P1High)
        } else if cleaned == "p2" or cleaned == "p2_standard" or cleaned == "standard" {
            Ok(P2Standard)
        } else if cleaned == "p3" or cleaned == "p3_backlog" or cleaned == "backlog" {
            Ok(P3Backlog)
        } else {
            Err("Invalid PriorityTier")
        }
    }

    priority_tier_to_str : PriorityTier -> Str
    priority_tier_to_str = |p|
        match p {
            P0Regulatory => "p0_regulatory"
            P1High => "p1_high"
            P2Standard => "p2_standard"
            P3Backlog => "p3_backlog"
        }

    parse_effort_tshirt : Str -> Result(EffortTshirt, Str)
    parse_effort_tshirt = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "s" or cleaned == "small" {
            Ok(EffortS)
        } else if cleaned == "m" or cleaned == "medium" {
            Ok(EffortM)
        } else if cleaned == "l" or cleaned == "large" {
            Ok(EffortL)
        } else if cleaned == "xl" or cleaned == "xlarge" {
            Ok(EffortXl)
        } else {
            Err("EffortTshirt must be s, m, l, or xl")
        }
    }

    effort_tshirt_to_str : EffortTshirt -> Str
    effort_tshirt_to_str = |e|
        match e {
            EffortS => "s"
            EffortM => "m"
            EffortL => "l"
            EffortXl => "xl"
        }

    parse_commitment_status : Str -> Result(CommitmentStatus, Str)
    parse_commitment_status = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "requested" {
            Ok(CommitRequested)
        } else if cleaned == "accepted" {
            Ok(CommitAccepted)
        } else if cleaned == "at_risk" {
            Ok(CommitAtRisk)
        } else if cleaned == "fulfilled" {
            Ok(CommitFulfilled)
        } else if cleaned == "breached" {
            Ok(CommitBreached)
        } else if cleaned == "renegotiated" {
            Ok(CommitRenegotiated)
        } else {
            Err("Invalid CommitmentStatus")
        }
    }

    commitment_status_to_str : CommitmentStatus -> Str
    commitment_status_to_str = |s|
        match s {
            CommitRequested => "requested"
            CommitAccepted => "accepted"
            CommitAtRisk => "at_risk"
            CommitFulfilled => "fulfilled"
            CommitBreached => "breached"
            CommitRenegotiated => "renegotiated"
        }

    parse_question_category : Str -> Result(QuestionCategory, Str)
    parse_question_category = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "business_definition" or cleaned == "business" {
            Ok(QBusinessDefinition)
        } else if cleaned == "technical_calculation" or cleaned == "technical" {
            Ok(QTechnicalCalculation)
        } else if cleaned == "policy_or_access" or cleaned == "policy" {
            Ok(QPolicyOrAccess)
        } else {
            Err("Invalid QuestionCategory")
        }
    }

    question_category_to_str : QuestionCategory -> Str
    question_category_to_str = |c|
        match c {
            QBusinessDefinition => "business_definition"
            QTechnicalCalculation => "technical_calculation"
            QPolicyOrAccess => "policy_or_access"
        }

    parse_compliance_pillar : Str -> Result(CompliancePillar, Str)
    parse_compliance_pillar = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "metadata" {
            Ok(PillarMetadata)
        } else if cleaned == "privacy" {
            Ok(PillarPrivacy)
        } else if cleaned == "risk" {
            Ok(PillarRisk)
        } else if cleaned == "ai" {
            Ok(PillarAi)
        } else if cleaned == "retention" {
            Ok(PillarRetention)
        } else if cleaned == "classification" {
            Ok(PillarClassification)
        } else {
            Err("CompliancePillar must be metadata, privacy, risk, ai, retention, or classification")
        }
    }

    compliance_pillar_to_str : CompliancePillar -> Str
    compliance_pillar_to_str = |p|
        match p {
            PillarMetadata => "metadata"
            PillarPrivacy => "privacy"
            PillarRisk => "risk"
            PillarAi => "ai"
            PillarRetention => "retention"
            PillarClassification => "classification"
        }

    maturity_level_from_pct : U64 -> MaturityLevel
    maturity_level_from_pct = |pct|
        if pct >= 95.U64 {
            L5Optimizing
        } else if pct >= 85.U64 {
            L4Governed
        } else if pct >= 70.U64 {
            L3Defined
        } else if pct >= 50.U64 {
            L2Managed
        } else {
            L1Initial
        }

    maturity_level_to_str : MaturityLevel -> Str
    maturity_level_to_str = |lvl|
        match lvl {
            L1Initial => "L1 Initial"
            L2Managed => "L2 Managed"
            L3Defined => "L3 Defined"
            L4Governed => "L4 Governed"
            L5Optimizing => "L5 Optimizing"
        }

    parse_waiver_status : Str -> Result(WaiverStatus, Str)
    parse_waiver_status = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "pending" {
            Ok(WaiverPending)
        } else if cleaned == "approved" {
            Ok(WaiverApproved)
        } else if cleaned == "denied" {
            Ok(WaiverDenied)
        } else if cleaned == "expired" {
            Ok(WaiverExpired)
        } else {
            Err("WaiverStatus must be pending, approved, denied, or expired")
        }
    }

    waiver_status_to_str : WaiverStatus -> Str
    waiver_status_to_str = |w|
        match w {
            WaiverPending => "pending"
            WaiverApproved => "approved"
            WaiverDenied => "denied"
            WaiverExpired => "expired"
        }

    # --- 16. Operational Ontology & Knowledge Graph Shared ADTs ---

    ConceptRelationKind : [
        ConceptBroader,
        ConceptNarrower,
        ConceptRelated,
        ConceptDerivedFrom,
        ConceptSupersedes,
        ConceptEquivalentTo,
    ]

    ObjectBindingRole : [
        SystemOfRecord,
        AnalyticalFact,
        Enrichment,
        UnstructuredCorpus,
        Crosswalk,
    ]

    OntologyNodeKind : [
        OntoDomain,
        OntoSubDomain,
        OntoPrincipal,
        OntoConcept,
        OntoObjectType,
        OntoSemanticMetric,
        OntoSemanticView,
        OntoUcMetricView,
        OntoDataContract,
        OntoDataProduct,
        OntoUnstructuredCorpus,
        OntoActionType,
        OntoWorkflowDefinition,
        OntoCertificationRecord,
        OntoDqIncident,
        OntoComplianceWaiver,
        OntoQaThread,
    ]

    ActionExecutionKind : [
        HitlWorkflowAction,
        ReadOnlyFunctionAction,
    ]

    parse_concept_relation_kind : Str -> Try(ConceptRelationKind, Str)
    parse_concept_relation_kind = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "broader" {
            Ok(ConceptBroader)
        } else if cleaned == "narrower" {
            Ok(ConceptNarrower)
        } else if cleaned == "related" {
            Ok(ConceptRelated)
        } else if cleaned == "derived_from" or cleaned == "derivedfrom" {
            Ok(ConceptDerivedFrom)
        } else if cleaned == "supersedes" {
            Ok(ConceptSupersedes)
        } else if cleaned == "equivalent_to" or cleaned == "equivalentto" or cleaned == "same_as" {
            Ok(ConceptEquivalentTo)
        } else {
            Err("ConceptRelationKind must be broader, narrower, related, derived_from, supersedes, or equivalent_to")
        }
    }

    concept_relation_kind_to_str : ConceptRelationKind -> Str
    concept_relation_kind_to_str = |kind|
        match kind {
            ConceptBroader => "broader"
            ConceptNarrower => "narrower"
            ConceptRelated => "related"
            ConceptDerivedFrom => "derived_from"
            ConceptSupersedes => "supersedes"
            ConceptEquivalentTo => "equivalent_to"
        }

    parse_object_binding_role : Str -> Try(ObjectBindingRole, Str)
    parse_object_binding_role = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "system_of_record" or cleaned == "sor" {
            Ok(SystemOfRecord)
        } else if cleaned == "analytical_fact" {
            Ok(AnalyticalFact)
        } else if cleaned == "enrichment" {
            Ok(Enrichment)
        } else if cleaned == "unstructured_corpus" {
            Ok(UnstructuredCorpus)
        } else if cleaned == "crosswalk" {
            Ok(Crosswalk)
        } else {
            Err("ObjectBindingRole must be system_of_record, analytical_fact, enrichment, unstructured_corpus, or crosswalk")
        }
    }

    object_binding_role_to_str : ObjectBindingRole -> Str
    object_binding_role_to_str = |role|
        match role {
            SystemOfRecord => "system_of_record"
            AnalyticalFact => "analytical_fact"
            Enrichment => "enrichment"
            UnstructuredCorpus => "unstructured_corpus"
            Crosswalk => "crosswalk"
        }

    parse_ontology_node_kind : Str -> Try(OntologyNodeKind, Str)
    parse_ontology_node_kind = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "domain" {
            Ok(OntoDomain)
        } else if cleaned == "sub_domain" {
            Ok(OntoSubDomain)
        } else if cleaned == "principal" {
            Ok(OntoPrincipal)
        } else if cleaned == "concept" {
            Ok(OntoConcept)
        } else if cleaned == "object_type" {
            Ok(OntoObjectType)
        } else if cleaned == "semantic_metric" {
            Ok(OntoSemanticMetric)
        } else if cleaned == "semantic_view" {
            Ok(OntoSemanticView)
        } else if cleaned == "uc_metric_view" {
            Ok(OntoUcMetricView)
        } else if cleaned == "data_contract" {
            Ok(OntoDataContract)
        } else if cleaned == "data_product" {
            Ok(OntoDataProduct)
        } else if cleaned == "unstructured_corpus" {
            Ok(OntoUnstructuredCorpus)
        } else if cleaned == "action_type" {
            Ok(OntoActionType)
        } else if cleaned == "workflow_definition" {
            Ok(OntoWorkflowDefinition)
        } else if cleaned == "certification_record" {
            Ok(OntoCertificationRecord)
        } else if cleaned == "dq_incident" {
            Ok(OntoDqIncident)
        } else if cleaned == "compliance_waiver" {
            Ok(OntoComplianceWaiver)
        } else if cleaned == "qa_thread" {
            Ok(OntoQaThread)
        } else {
            Err("unknown OntologyNodeKind")
        }
    }

    ontology_node_kind_to_str : OntologyNodeKind -> Str
    ontology_node_kind_to_str = |kind|
        match kind {
            OntoDomain => "domain"
            OntoSubDomain => "sub_domain"
            OntoPrincipal => "principal"
            OntoConcept => "concept"
            OntoObjectType => "object_type"
            OntoSemanticMetric => "semantic_metric"
            OntoSemanticView => "semantic_view"
            OntoUcMetricView => "uc_metric_view"
            OntoDataContract => "data_contract"
            OntoDataProduct => "data_product"
            OntoUnstructuredCorpus => "unstructured_corpus"
            OntoActionType => "action_type"
            OntoWorkflowDefinition => "workflow_definition"
            OntoCertificationRecord => "certification_record"
            OntoDqIncident => "dq_incident"
            OntoComplianceWaiver => "compliance_waiver"
            OntoQaThread => "qa_thread"
        }

    parse_action_execution_kind : Str -> Try(ActionExecutionKind, Str)
    parse_action_execution_kind = |raw| {
        cleaned = ascii_lower(raw.trim())
        if cleaned == "hitl_workflow" {
            Ok(HitlWorkflowAction)
        } else if cleaned == "read_only_function" {
            Ok(ReadOnlyFunctionAction)
        } else {
            Err("ActionExecutionKind must be hitl_workflow or read_only_function")
        }
    }

    action_execution_kind_to_str : ActionExecutionKind -> Str
    action_execution_kind_to_str = |kind|
        match kind {
            HitlWorkflowAction => "hitl_workflow"
            ReadOnlyFunctionAction => "read_only_function"
        }
}

# --- Phase 3 Unit Tests ---

expect {
    c1 = FormTypes.parse_sla_target("15 minutes")
    p1 = FormTypes.parse_sla_target("30 minutes")
    c2 = FormTypes.parse_sla_target("99.95%")
    p2 = FormTypes.parse_sla_target("99.90%")
    p3 = FormTypes.parse_sla_target("99.99%")
    match (c1, p1, c2, p2, p3) {
        (Ok(a), Ok(b), Ok(x), Ok(y), Ok(z)) =>
            FormTypes.is_sla_weakened("freshness", a, b) == Ok(True)
                and FormTypes.is_sla_weakened("freshness", b, a) == Ok(False)
                and FormTypes.is_sla_weakened("availability", x, y) == Ok(True)
                and FormTypes.is_sla_weakened("availability", x, z) == Ok(False)
                and FormTypes.is_sla_weakened("freshness", a, y).is_err()
        _ => False
    }
}

expect {
    v1 = FormTypes.parse_semver("v1.2.3")
    v2 = FormTypes.parse_semver("0.9.0-rc2")
    bad = FormTypes.parse_semver("not-a-version")
    match (v1, v2) {
        (Ok(a), Ok(b)) =>
            FormTypes.format_semver(FormTypes.bump_semver(a, "minor")) == "v1.3.0"
                and FormTypes.format_semver(FormTypes.bump_semver(b, "patch")) == "0.9.1"
                and bad.is_err()
        _ => False
    }
}

expect {
    pk = FormTypes.parse_partition_key("NASDAQ")
    sl = FormTypes.parse_slice_ref("venue_depth")
    dl = FormTypes.parse_delegation_ref("del-copilot-alice-01")
    pk.is_ok() and sl.is_ok() and dl.is_ok()
}

# --- Phase 2 Unit Tests ---

expect {
    ok_ds = FormTypes.parse_asset_ref("caspian.trades", [Dataset])
    ok_contract = FormTypes.parse_asset_ref("urn:datacontract:caspian:trades", [Contract, Dataset])
    bad_kind = FormTypes.parse_asset_ref("urn:semantic:caspian:asset-management", [Dataset])
    bad_chars = FormTypes.parse_asset_ref("bad id with spaces", [Dataset])
    match (ok_ds, ok_contract) {
        (Ok(a), Ok(c)) =>
            FormTypes.asset_ref_id(a) == "caspian.trades"
                and FormTypes.asset_ref_kind_str(a) == "dataset"
                and FormTypes.asset_ref_kind_str(c) == "contract"
                and bad_kind.is_err()
                and bad_chars.is_err()
        _ => False
    }
}

expect {
    ok_col = FormTypes.parse_schema_target("fee_bps", [PhysicalColumn])
    ok_met = FormTypes.parse_schema_target("metric:asset_mgmt.finance.aum_gaap", [PhysicalColumn, SemanticMetric])
    bad_met = FormTypes.parse_schema_target("metric:foo", [PhysicalColumn])
    match (ok_col, ok_met) {
        (Ok(c), Ok(m)) =>
            FormTypes.schema_target_id(c) == "fee_bps"
                and FormTypes.schema_target_id(m) == "asset_mgmt.finance.aum_gaap"
                and FormTypes.schema_target_kind_str(m) == "metric"
                and bad_met.is_err()
        _ => False
    }
}

expect {
    ok_term = FormTypes.parse_term_status("approved")
    ok_scope = FormTypes.parse_term_scope("enterprise_canonical")
    ok_bind = FormTypes.parse_physical_binding_kind("semantic_metric")
    ok_sev = FormTypes.parse_dq_severity("p1_critical")
    ok_inc = FormTypes.parse_dq_incident_status("linked_to_work")
    ok_trk = FormTypes.parse_work_tracker_provider("servicenow")
    bad_trk = FormTypes.parse_work_tracker_provider("excel")
    match (ok_term, ok_scope, ok_bind, ok_sev, ok_inc, ok_trk) {
        (Ok(t), Ok(sc), Ok(b), Ok(sv), Ok(inc), Ok(tr)) =>
            FormTypes.term_status_to_str(t) == "approved"
                and FormTypes.term_scope_requires_governor(sc)
                and FormTypes.physical_binding_kind_to_str(b) == "semantic_metric"
                and FormTypes.dq_severity_to_str(sv) == "p1_critical"
                and FormTypes.dq_incident_status_to_str(inc) == "linked_to_work"
                and FormTypes.work_tracker_provider_to_str(tr) == "servicenow"
                and bad_trk.is_err()
        _ => False
    }
}

expect {
    ok_conf = FormTypes.parse_classification("confidential")
    bad_tier = FormTypes.parse_classification("top_secret")
    match ok_conf {
        Ok(c) =>
            FormTypes.classification_to_str(c) == "CONFIDENTIAL"
                and FormTypes.classification_requires_sod(c)
                and bad_tier.is_err()
        Err(_) => False
    }
}

expect {
    ok_pct = FormTypes.parse_bounded_measure(Percentage, 98.U64, 0.U64, 100.U64)
    bad_pct = FormTypes.parse_bounded_measure(Percentage, 105.U64, 0.U64, 100.U64)
    ok_ttl = FormTypes.parse_bounded_measure(DurationDays, 30.U64, 1.U64, 365.U64)
    bad_ttl = FormTypes.parse_bounded_measure(DurationDays, 0.U64, 1.U64, 365.U64)
    match (ok_pct, ok_ttl) {
        (Ok(p), Ok(t)) =>
            FormTypes.bounded_measure_value(p) == 98.U64
                and FormTypes.bounded_measure_tone(p) == "healthy"
                and FormTypes.bounded_measure_value(t) == 30.U64
                and bad_pct.is_err()
                and bad_ttl.is_err()
        _ => False
    }
}

# --- Unit Tests (verified by `roc test` AND `cargo test`!) ---

expect FormTypes.parse_calendar_year(999.U16).is_err()
expect FormTypes.parse_calendar_year(1000.U16).is_ok()
expect FormTypes.parse_calendar_year(2026.U16).is_ok()
expect FormTypes.parse_calendar_year(9999.U16).is_ok()

expect {
    res = FormTypes.parse_period_str("2026-Q4")
    bad_q = FormTypes.parse_period_str("2026-Q5")
    bad_y = FormTypes.parse_period_str("999-Q1")
    match res {
        Ok(p) =>
            FormTypes.format_period(p) == "2026-Q4"
                and FormTypes.period_to_json(p) == "{\"year\":2026,\"quarter\":\"Q4\",\"label\":\"2026-Q4\"}"
                and bad_q.is_err()
                and bad_y.is_err()
        Err(_) => False
    }
}

expect {
    dom_ok = FormTypes.parse_taxonomy_scope_wire("domain:ig", DomainOrSubDomain)
    sub_ok = FormTypes.parse_taxonomy_scope_wire("sub_domain:ig:ig_market_execution_analytics", DomainOrSubDomain)
    sub_rejected = FormTypes.parse_taxonomy_scope_wire("sub_domain:ig:ig_market_execution_analytics", DomainOnly)
    dom_rejected = FormTypes.parse_taxonomy_scope_wire("domain:ig", SubDomainOnly)
    dom_ok.is_ok()
        and sub_ok.is_ok()
        and sub_rejected.is_err()
        and dom_rejected.is_err()
}

expect {
    ok_rel = FormTypes.parse_concept_relation_kind("derived_from")
    ok_role = FormTypes.parse_object_binding_role("system_of_record")
    ok_node = FormTypes.parse_ontology_node_kind("object_type")
    ok_act = FormTypes.parse_action_execution_kind("hitl_workflow")
    bad_rel = FormTypes.parse_concept_relation_kind("unknown_edge")
    match (ok_rel, ok_role, ok_node, ok_act) {
        (Ok(r), Ok(b), Ok(n), Ok(a)) =>
            FormTypes.concept_relation_kind_to_str(r) == "derived_from"
                and FormTypes.object_binding_role_to_str(b) == "system_of_record"
                and FormTypes.ontology_node_kind_to_str(n) == "object_type"
                and FormTypes.action_execution_kind_to_str(a) == "hitl_workflow"
                and bad_rel.is_err()
        _ => False
    }
}

expect {
    wire = "dataset|caspian.trades|freshness+completeness;product|equities-execution-suite|availability+cls_coverage||Q4 review"
    parsed = FormTypes.parse_certification_scope_wire(wire)
    empty_err = FormTypes.parse_certification_scope_wire("")
    missing_sla = FormTypes.parse_certification_scope_wire("dataset|caspian.trades|")
    match parsed {
        Ok(sc) =>
            FormTypes.certification_scope_target_count(sc) == 2.U64
                and FormTypes.format_certification_scope_wire(sc) == wire
                and empty_err.is_err()
                and missing_sla.is_err()
        Err(_) => False
    }
}
