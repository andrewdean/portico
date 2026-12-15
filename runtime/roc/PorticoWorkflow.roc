# Pure Roc 0.1.0 Workflow Typestate & Schema Validation Library (`PorticoWorkflow`)
# Demonstrates idiomatic functional domain modeling ("Parse, Don't Validate"):
# - Opaque nominal newtypes (`TaskId`, `FieldKey`, `FormSchemaId`) with private constructors
#   and fallible boundary parsers (`parse_task_id`, `parse_field_key`, `parse_schema_id`).
# - Phantom typestate (`Dirty`, `Validated`) parameterized over opaque `FormState(state)` so
#   `to_submit_payload_json : Str, FormState(Validated) -> Str` makes submitting an unvalidated
#   or invalid workflow form a compile-time type error.
# - Algebraic Data Types (`FieldKind`, `TaskLifecycle`, `ParsedValue`) covering rich dynamic
#   workflow forms, numeric bounds, attestations, and typed JSON serialization.

import FormTypes

PorticoWorkflow :: {}.{
    # --- Opaque Nominal Newtypes ---
    TaskId := Str
    FieldKey := Str
    FormSchemaId := Str

    # --- Phantom Typestate Tags ---
    Dirty : [Dirty]
    Validated : [Validated]

    # --- Domain ADTs & Records ---
    SelectOption : {
        value : Str,
        label : Str,
    }

    FieldKind : [
        Text({ min_len : U64, max_len : U64, multiline : Bool }),
        Integer({ has_min : Bool, min_val : I64, has_max : Bool, max_val : I64 }),
        Decimal,
        Boolean({ true_label : Str, false_label : Str }),
        SingleSelect(List(SelectOption)),
        MultiSelect(List(SelectOption)),
        DateTime,
        Attestation(Str),
        ReadOnlyContext(Str),
        TaxonomyScope(FormTypes.TaxonomySelectConstraint),
        CertificationPeriod({ min_year : U16, max_year : U16, default_current : Bool }),
        SlaScope({ source_scope_field : Str, allow_notes : Bool }),
        EntityRef({ allowed_kinds : List(FormTypes.EntityRefKind) }),
        SchemaTarget({ parent_entity_field : Str, allowed_kinds : List(FormTypes.SchemaTargetKind), allow_custom : Bool }),
        Classification({ allowed_tiers : List(FormTypes.DataClassification), show_sod_impact : Bool }),
        BoundedMeasure({ measure_kind : FormTypes.MeasureKind, min_val : U64, max_val : U64, presets : List(U64) }),
        SlaTarget({ parent_entity_field : Str, property_field : Str, compare_against_field : Str, sync_weakened_field : Str }),
        SemVer({ allow_prerelease : Bool }),
        PartitionKey({ parent_dataset_field : Str }),
        SliceRef,
        DelegationRef({ role : Str, linked_field : Str }),
        ActionScopes,
    ]

    FormFieldSpec : {
        key : FieldKey,
        label : Str,
        help_text : Str,
        required : Bool,
        default_value : Str,
        visible_when_field : Str,
        visible_when_equals : Str,
        branch_label : Str,
        kind : FieldKind,
    }

    FormSchema : {
        id : FormSchemaId,
        title : Str,
        description : Str,
        fields : List(FormFieldSpec),
    }

    TaskActionSpec : {
        outcome : Str,
        label : Str,
        style : Str,
        requires_valid_form : Bool,
    }

    TaskLifecycle : [
        Open,
        Escalated,
        Completed,
        Expired,
    ]

    FormEntry : {
        key : FieldKey,
        raw : Str,
    }

    FieldError : {
        field : Str,
        message : Str,
    }

    ParsedValue : [
        JsonStr(Str),
        JsonInt(I64),
        JsonDecimal(Str),
        JsonBool(Bool),
        JsonStrList(List(Str)),
        JsonRaw(Str),
    ]

    ParsedEntry : {
        key : FieldKey,
        value : ParsedValue,
    }

    # Opaque phantom-typed workflow form state.
    # Only `parse_form` can transition `FormState(Dirty)` -> `FormState(Validated)`.
    FormState(state) := {
        schema_id : FormSchemaId,
        entries : List(FormEntry),
        parsed : List(ParsedEntry),
        errors : List(FieldError),
    }

    # --- Named ASCII Byte & Validation Limit Constants ---
    ascii_space : U8
    ascii_space = 32.U8
    ascii_quote : U8
    ascii_quote = 34.U8
    ascii_plus : U8
    ascii_plus = 43.U8
    ascii_comma : U8
    ascii_comma = 44.U8
    ascii_dash : U8
    ascii_dash = 45.U8
    ascii_dot : U8
    ascii_dot = 46.U8
    ascii_slash : U8
    ascii_slash = 47.U8
    ascii_zero : U8
    ascii_zero = 48.U8
    ascii_nine : U8
    ascii_nine = 57.U8
    ascii_colon : U8
    ascii_colon = 58.U8
    ascii_upper_a : U8
    ascii_upper_a = 65.U8
    ascii_upper_t : U8
    ascii_upper_t = 84.U8
    ascii_upper_z : U8
    ascii_upper_z = 90.U8
    ascii_lbracket : U8
    ascii_lbracket = 91.U8
    ascii_backslash : U8
    ascii_backslash = 92.U8
    ascii_rbracket : U8
    ascii_rbracket = 93.U8
    ascii_underscore : U8
    ascii_underscore = 95.U8
    ascii_lower_a : U8
    ascii_lower_a = 97.U8
    ascii_lower_z : U8
    ascii_lower_z = 122.U8
    ascii_lbrace : U8
    ascii_lbrace = 123.U8
    ascii_rbrace : U8
    ascii_rbrace = 125.U8
    ascii_case_offset : U8
    ascii_case_offset = 32.U8

    max_task_id_bytes : U64
    max_task_id_bytes = 128.U64
    max_field_key_bytes : U64
    max_field_key_bytes = 64.U64
    max_schema_id_bytes : U64
    max_schema_id_bytes = 128.U64
    min_iso_date_bytes : U64
    min_iso_date_bytes = 10.U64
    iso_date_first_dash_idx : U64
    iso_date_first_dash_idx = 4.U64
    iso_date_second_dash_idx : U64
    iso_date_second_dash_idx = 7.U64
    decimal_base_u64 : U64
    decimal_base_u64 = 10.U64
    decimal_base_i64 : I64
    decimal_base_i64 = 10.I64

    # --- ASCII Character Predicates ---
    is_ascii_digit : U8 -> Bool
    is_ascii_digit = |b| b >= ascii_zero and b <= ascii_nine

    is_ascii_alpha : U8 -> Bool
    is_ascii_alpha = |b|
        (b >= ascii_upper_a and b <= ascii_upper_z)
            or (b >= ascii_lower_a and b <= ascii_lower_z)

    is_task_id_byte : U8 -> Bool
    is_task_id_byte = |b|
        is_ascii_alpha(b)
            or is_ascii_digit(b)
            or b == ascii_dash
            or b == ascii_underscore
            or b == ascii_dot
            or b == ascii_colon

    is_field_key_byte : U8 -> Bool
    is_field_key_byte = |b|
        is_ascii_alpha(b)
            or is_ascii_digit(b)
            or b == ascii_underscore
            or b == ascii_dash
            or b == ascii_dot

    is_schema_id_byte : U8 -> Bool
    is_schema_id_byte = |b|
        is_task_id_byte(b) or b == ascii_slash

    # --- Boundary Parsers (Parse, Don't Validate) ---
    parse_task_id : Str -> Try(TaskId, Str)
    parse_task_id = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.is_empty() {
            Err("TaskId cannot be empty")
        } else if bytes.len() > max_task_id_bytes {
            Err("TaskId exceeds maximum length of 128 characters")
        } else if !(bytes |> List.all(is_task_id_byte)) {
            Err("TaskId contains invalid characters")
        } else {
            Ok(TaskId.(trimmed))
        }
    }

    parse_field_key : Str -> Try(FieldKey, Str)
    parse_field_key = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.is_empty() {
            Err("FieldKey cannot be empty")
        } else if bytes.len() > max_field_key_bytes {
            Err("FieldKey exceeds maximum length of 64 characters")
        } else {
            first_ok = match bytes.get(0) {
                Ok(b) => is_ascii_alpha(b) or b == ascii_underscore
                Err(_) => False
            }
            if !first_ok {
                Err("FieldKey must start with an ASCII letter or underscore")
            } else if !(bytes |> List.all(is_field_key_byte)) {
                Err("FieldKey contains invalid characters")
            } else {
                Ok(FieldKey.(trimmed))
            }
        }
    }

    parse_schema_id : Str -> Try(FormSchemaId, Str)
    parse_schema_id = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.is_empty() {
            Err("FormSchemaId cannot be empty")
        } else if bytes.len() > max_schema_id_bytes {
            Err("FormSchemaId exceeds maximum length of 128 characters")
        } else if !(bytes |> List.all(is_schema_id_byte)) {
            Err("FormSchemaId contains invalid characters")
        } else {
            Ok(FormSchemaId.(trimmed))
        }
    }

    task_id_str : TaskId -> Str
    task_id_str = |TaskId.(s)| s

    field_key_str : FieldKey -> Str
    field_key_str = |FieldKey.(s)| s

    schema_id_str : FormSchemaId -> Str
    schema_id_str = |FormSchemaId.(s)| s

    # --- TaskLifecycle Helpers ---
    ascii_lower : Str -> Str
    ascii_lower = |s|
        s.to_utf8()
        |> List.map(|b| if b >= ascii_upper_a and b <= ascii_upper_z { b + ascii_case_offset } else { b })
        |> Str.from_utf8_lossy()

    parse_lifecycle : Str -> Try(TaskLifecycle, Str)
    parse_lifecycle = |raw| match ascii_lower(raw.trim()) {
        "open" => Ok(Open)
        "escalated" => Ok(Escalated)
        "completed" => Ok(Completed)
        "expired" => Ok(Expired)
        other => Err("Unknown task lifecycle: ${other}")
    }

    lifecycle_str : TaskLifecycle -> Str
    lifecycle_str = |lc| match lc {
        Open => "open"
        Escalated => "escalated"
        Completed => "completed"
        Expired => "expired"
    }

    is_terminal_lifecycle : TaskLifecycle -> Bool
    is_terminal_lifecycle = |lc| match lc {
        Open | Escalated => False
        Completed | Expired => True
    }

    # --- Pure Numeric Parsing Helpers ---
    parse_u64 : Str -> Try(U64, Str)
    parse_u64 = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.is_empty() {
            Err("Empty unsigned integer")
        } else {
            res =
                bytes
                |> List.fold(
                    Ok(0.U64),
                    |acc, b| match acc {
                        Err(e) => Err(e)
                        Ok(n) =>
                            if is_ascii_digit(b) {
                                Ok(n * decimal_base_u64 + (b - ascii_zero).to_u64())
                            } else {
                                Err("Invalid unsigned integer")
                            }
                    },
                )
            res
        }
    }

    parse_i64 : Str -> Try(I64, Str)
    parse_i64 = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.is_empty() {
            Err("Empty integer")
        } else {
            (is_neg, digit_bytes) = match bytes.get(0) {
                Ok(b) =>
                    if b == ascii_dash {
                        (True, bytes.drop_first(1))
                    } else if b == ascii_plus {
                        (False, bytes.drop_first(1))
                    } else {
                        (False, bytes)
                    }
                Err(_) => (False, bytes)
            }
            if digit_bytes.is_empty() {
                Err("Integer has no digits")
            } else {
                res =
                    digit_bytes
                    |> List.fold(
                        Ok(0.I64),
                        |acc, b| match acc {
                            Err(e) => Err(e)
                            Ok(n) =>
                                if is_ascii_digit(b) {
                                    digit = (b - ascii_zero).to_i64()
                                    if is_neg {
                                        Ok(n * decimal_base_i64 - digit)
                                    } else {
                                        Ok(n * decimal_base_i64 + digit)
                                    }
                                } else {
                                    Err("Must be a valid integer")
                                }
                        },
                    )
                res
            }
        }
    }

    is_valid_decimal : Str -> Bool
    is_valid_decimal = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.is_empty() {
            False
        } else {
            body = match bytes.get(0) {
                Ok(b) => if b == ascii_dash or b == ascii_plus { bytes.drop_first(1) } else { bytes }
                Err(_) => bytes
            }
            if body.is_empty() {
                False
            } else {
                st =
                    body
                    |> List.fold(
                        { ok: True, dots: 0.U64, digits: 0.U64 },
                        |acc, b|
                            if !acc.ok {
                                acc
                            } else if is_ascii_digit(b) {
                                { ..acc, digits: acc.digits + 1 }
                            } else if b == ascii_dot and acc.dots == 0 {
                                { ..acc, dots: 1 }
                            } else {
                                { ..acc, ok: False }
                            },
                    )
                st.ok and st.digits > 0
            }
        }
    }

    is_valid_datetime : Str -> Bool
    is_valid_datetime = |raw| {
        trimmed = raw.trim()
        bytes = trimmed.to_utf8()
        if bytes.len() < min_iso_date_bytes {
            False
        } else {
            # Expect YYYY-MM-DD prefix with valid date/time characters afterwards
            b4_ok = match bytes.get(iso_date_first_dash_idx) {
                Ok(b) => b == ascii_dash
                Err(_) => False
            }
            b7_ok = match bytes.get(iso_date_second_dash_idx) {
                Ok(b) => b == ascii_dash
                Err(_) => False
            }
            chars_ok =
                bytes
                |> List.all(|b|
                    is_ascii_digit(b)
                        or b == ascii_dash
                        or b == ascii_colon
                        or b == ascii_upper_t
                        or b == ascii_space
                        or b == ascii_upper_z
                        or b == ascii_plus
                        or b == ascii_dot
                )
            b4_ok and b7_ok and chars_ok
        }
    }

    # --- FormState Construction & Accessors ---
    empty_dirty : {} -> FormState(Dirty)
    empty_dirty = |{}|
        FormState.({
            schema_id: FormSchemaId.("uninitialized"),
            entries: [],
            parsed: [],
            errors: [],
        })

    lookup_raw : List({ key : Str, raw : Str }), Str -> Try(Str, [Missing])
    lookup_raw = |pairs, target|
        pairs
        |> List.keep_if(|p| p.key == target)
        |> List.last()
        |> Try.map_ok(|p| p.raw)
        |> Try.map_err(|_| Missing)

    init_dirty : FormSchema, List({ key : Str, raw : Str }) -> FormState(Dirty)
    init_dirty = |schema, initial_pairs| {
        entries =
            schema.fields
            |> List.map(|field| {
                k = field_key_str(field.key)
                raw = match lookup_raw(initial_pairs, k) {
                    Ok(v) => v
                    Err(_) =>
                        if !field.default_value.is_empty() {
                            field.default_value
                        } else {
                            match field.kind {
                                Boolean(_) | Attestation(_) => "false"
                                ReadOnlyContext(ctx) => ctx
                                _ => ""
                            }
                        }
                }
                { key: field.key, raw }
            })
        FormState.({
            schema_id: schema.id,
            entries,
            parsed: [],
            errors: [],
        })
    }

    set_entry : FormState(Dirty), FieldKey, Str -> FormState(Dirty)
    set_entry = |FormState.(st), target_key, next_raw| {
        target_str = field_key_str(target_key)
        exists = st.entries |> List.any(|e| field_key_str(e.key) == target_str)
        next_entries =
            if exists {
                st.entries
                |> List.map(|e|
                    if field_key_str(e.key) == target_str {
                        { key: e.key, raw: next_raw }
                    } else {
                        e
                    }
                )
            } else {
                st.entries.append({ key: target_key, raw: next_raw })
            }
        next_errors = st.errors |> List.drop_if(|err| err.field == target_str)
        FormState.({
            schema_id: st.schema_id,
            entries: next_entries,
            parsed: [],
            errors: next_errors,
        })
    }

    set_entry_str : FormState(Dirty), Str, Str -> FormState(Dirty)
    set_entry_str = |state, raw_key, next_raw| match parse_field_key(raw_key) {
        Ok(k) => set_entry(state, k, next_raw)
        Err(_) => state
    }

    get_entry : FormState(state), Str -> Str
    get_entry = |FormState.(st), target_key|
        st.entries
        |> List.keep_if(|e| field_key_str(e.key) == target_key)
        |> List.last()
        |> Try.map_ok(|e| e.raw)
        |> Try.ok_or("")

    form_errors : FormState(state) -> List(FieldError)
    form_errors = |FormState.(st)| st.errors

    field_error : FormState(state), Str -> Try(Str, [NoError])
    field_error = |FormState.(st), target_key|
        st.errors
        |> List.find_first(|e| e.field == target_key)
        |> Try.map_ok(|e| e.message)
        |> Try.map_err(|_| NoError)

    form_schema_id : FormState(state) -> FormSchemaId
    form_schema_id = |FormState.(st)| st.schema_id

    form_entries : FormState(state) -> List(FormEntry)
    form_entries = |FormState.(st)| st.entries

    to_dirty : FormState(state) -> FormState(Dirty)
    to_dirty = |FormState.(st)|
        FormState.({
            schema_id: st.schema_id,
            entries: st.entries,
            parsed: [],
            errors: st.errors,
        })

    # --- Core Typestate Transition: Dirty -> Try(Validated, Dirty) ---
    parse_single_field : FormFieldSpec, Str -> Try(Try(ParsedValue, [Skip]), Str)
    parse_single_field = |field, raw| {
        trimmed = raw.trim()
        match field.kind {
            ReadOnlyContext(_) => Ok(Err(Skip))

            Attestation(_) =>
                if trimmed == "true" {
                    Ok(Ok(JsonBool(True)))
                } else {
                    Err("Attestation must be confirmed before submission")
                }

            Boolean(_) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("This field is required")
                    } else {
                        Ok(Ok(JsonBool(False)))
                    }
                } else if trimmed == "true" {
                    Ok(Ok(JsonBool(True)))
                } else if trimmed == "false" {
                    Ok(Ok(JsonBool(False)))
                } else {
                    Err("Must be true or false")
                }

            Text(cfg) => {
                byte_len = trimmed.to_utf8().len()
                if byte_len == 0 {
                    if field.required {
                        Err("This field is required")
                    } else {
                        Ok(Ok(JsonStr("")))
                    }
                } else if cfg.min_len > 0 and byte_len < cfg.min_len {
                    Err("Must be at least ${cfg.min_len.to_str()} characters")
                } else if cfg.max_len > 0 and byte_len > cfg.max_len {
                    Err("Must be at most ${cfg.max_len.to_str()} characters")
                } else {
                    Ok(Ok(JsonStr(trimmed)))
                }
            }

            Integer(bounds) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("This field is required")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match parse_i64(trimmed) {
                        Err(_) => Err("Must be a valid integer")
                        Ok(n) =>
                            if bounds.has_min and n < bounds.min_val {
                                Err("Must be at least ${bounds.min_val.to_str()}")
                            } else if bounds.has_max and n > bounds.max_val {
                                Err("Must be at most ${bounds.max_val.to_str()}")
                            } else {
                                Ok(Ok(JsonInt(n)))
                            }
                    }
                }

            Decimal =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("This field is required")
                    } else {
                        Ok(Err(Skip))
                    }
                } else if !is_valid_decimal(trimmed) {
                    Err("Must be a valid decimal number")
                } else {
                    Ok(Ok(JsonDecimal(trimmed)))
                }

            SingleSelect(options) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select an option")
                    } else {
                        Ok(Ok(JsonStr("")))
                    }
                } else if options |> List.any(|opt| opt.value == trimmed) {
                    Ok(Ok(JsonStr(trimmed)))
                } else {
                    Err("Selected value '${trimmed}' is not a valid option")
                }

            MultiSelect(options) => {
                selected =
                    trimmed.split_on(",")
                    |> List.map(|s| s.trim())
                    |> List.keep_if(|s| !s.is_empty())
                if selected.is_empty() {
                    if field.required {
                        Err("Select at least one option")
                    } else {
                        Ok(Ok(JsonStrList([])))
                    }
                } else {
                    all_valid =
                        selected
                        |> List.all(|v| options |> List.any(|opt| opt.value == v))
                    if all_valid {
                        Ok(Ok(JsonStrList(selected)))
                    } else {
                        Err("Contains an unsupported option")
                    }
                }
            }

            DateTime =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("This field is required")
                    } else {
                        Ok(Err(Skip))
                    }
                } else if is_valid_datetime(trimmed) {
                    Ok(Ok(JsonStr(trimmed)))
                } else {
                    Err("Must be an ISO-8601 date/time (YYYY-MM-DD...)")
                }

            TaxonomyScope(constraint) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select a Domain or Sub-Domain")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    # Wire format: "domain:ig::Investment Group (IG)" or "sub_domain:ig:sub::IG / Sub"
                    parts = trimmed.split_on("::")
                    wire = (parts.get(0.U64) |> Try.ok_or("")).trim()
                    lbl = (parts.get(1.U64) |> Try.ok_or("")).trim()
                    match FormTypes.parse_taxonomy_scope_wire(wire, constraint) {
                        Ok(scope) => Ok(Ok(JsonRaw(FormTypes.taxonomy_scope_to_json(scope, lbl))))
                        Err(msg) => Err(msg)
                    }
                }

            CertificationPeriod(cfg) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Select a calendar year and quarter (e.g. 2026-Q4)")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_period_str(trimmed) {
                        Ok(period) => {
                            y = FormTypes.calendar_year_value(FormTypes.period_year(period))
                            if y < cfg.min_year {
                                Err("Calendar year must be >= ${cfg.min_year.to_str()}")
                            } else if y > cfg.max_year {
                                Err("Calendar year must be <= ${cfg.max_year.to_str()}")
                            } else {
                                Ok(Ok(JsonRaw(FormTypes.period_to_json(period))))
                            }
                        }
                        Err(msg) => Err(msg)
                    }
                }

            SlaScope(_) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Select at least one dataset or data product and its SLA dimensions")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_certification_scope_wire(trimmed) {
                        Ok(scope) => Ok(Ok(JsonRaw(FormTypes.certification_scope_to_json(scope))))
                        Err(msg) => Err(msg)
                    }
                }

            EntityRef(cfg) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select a governed asset, contract, or model")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_asset_ref(trimmed, cfg.allowed_kinds) {
                        Ok(aref) => Ok(Ok(JsonStr(FormTypes.asset_ref_id(aref))))
                        Err(msg) => Err(msg)
                    }
                }

            SchemaTarget(cfg) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select a column, semantic metric, or entity")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_schema_target(trimmed, cfg.allowed_kinds) {
                        Ok(st) => Ok(Ok(JsonStr(FormTypes.schema_target_id(st))))
                        Err(msg) => Err(msg)
                    }
                }

            Classification(cfg) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select a data classification tier")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_classification(trimmed) {
                        Err(msg) => Err(msg)
                        Ok(tier) => {
                            tier_s = FormTypes.classification_to_str(tier)
                            allowed_ok =
                                cfg.allowed_tiers.is_empty()
                                    or (cfg.allowed_tiers |> List.any(|t| FormTypes.classification_to_str(t) == tier_s))
                            if allowed_ok {
                                Ok(Ok(JsonStr(tier_s)))
                            } else {
                                Err("Classification tier '${tier_s}' is not permitted for this workflow")
                            }
                        }
                    }
                }

            BoundedMeasure(cfg) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please enter a valid measure value")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match parse_u64(trimmed) {
                        Err(_) => Err("Must be a non-negative whole number")
                        Ok(n) => match FormTypes.parse_bounded_measure(cfg.measure_kind, n, cfg.min_val, cfg.max_val) {
                            Err(msg) => Err(msg)
                            Ok(m) => Ok(Ok(JsonRaw(FormTypes.bounded_measure_value(m).to_str())))
                        }
                    }
                }

            SlaTarget(_) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Enter an SLA target (e.g. '15 minutes', '500 ms', or '99.95%')")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_sla_target(trimmed) {
                        Ok(t) => Ok(Ok(JsonStr(FormTypes.sla_target_display(t))))
                        Err(msg) => Err(msg)
                    }
                }

            SemVer(_) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Enter a semantic version (e.g. 1.2.0 or v0.9.0-rc2)")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_semver(trimmed) {
                        Ok(v) => Ok(Ok(JsonStr(FormTypes.format_semver(v))))
                        Err(msg) => Err(msg)
                    }
                }

            PartitionKey(_) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Select a venue or enter a partition key")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_partition_key(trimmed) {
                        Ok(pk) => Ok(Ok(JsonStr(FormTypes.partition_key_str(pk))))
                        Err(msg) => Err(msg)
                    }
                }

            SliceRef =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select a target capability")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_slice_ref(trimmed) {
                        Ok(sr) => Ok(Ok(JsonStr(FormTypes.slice_ref_str(sr))))
                        Err(msg) => Err(msg)
                    }
                }

            DelegationRef(_) =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Please select an AI agent or OBO delegation")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    match FormTypes.parse_delegation_ref(trimmed) {
                        Ok(dr) => Ok(Ok(JsonStr(FormTypes.delegation_ref_str(dr))))
                        Err(msg) => Err(msg)
                    }
                }

            ActionScopes =>
                if trimmed.is_empty() {
                    if field.required {
                        Err("Select at least one Action permission scope")
                    } else {
                        Ok(Err(Skip))
                    }
                } else {
                    Ok(Ok(JsonStr(trimmed)))
                }
        }
    }

    is_field_visible : FormFieldSpec, FormState(Dirty) -> Bool
    is_field_visible = |field, st|
        if field.visible_when_field.trim().is_empty() {
            True
        } else {
            cur = ascii_lower(get_entry(st, field.visible_when_field).trim())
            target = ascii_lower(field.visible_when_equals.trim())
            cur == target
        }

    parse_form : FormSchema, FormState(Dirty) -> Try(FormState(Validated), FormState(Dirty))
    parse_form = |schema, FormState.(st)| {
        init_acc = { parsed: [], errors: [] }
        result =
            schema.fields
            |> List.fold(
                init_acc,
                |acc, field|
                    if !is_field_visible(field, FormState.(st)) {
                        acc
                    } else {
                        key_s = field_key_str(field.key)
                        raw = get_entry(FormState.(st), key_s)
                        match parse_single_field(field, raw) {
                            Ok(Ok(val)) => {
                                ..acc,
                                parsed: acc.parsed.append({ key: field.key, value: val }),
                            }
                            Ok(Err(Skip)) => acc
                            Err(msg) => {
                                ..acc,
                                errors: acc.errors.append({ field: key_s, message: msg }),
                            }
                        }
                    },
            )
        if result.errors.is_empty() {
            Ok(FormState.({
                schema_id: schema.id,
                entries: st.entries,
                parsed: result.parsed,
                errors: [],
            }))
        } else {
            Err(FormState.({
                schema_id: schema.id,
                entries: st.entries,
                parsed: [],
                errors: result.errors,
            }))
        }
    }

    # --- Compile-Time Guarded JSON Payload Serialization ---
    escape_json_str : Str -> Str
    escape_json_str = |s|
        s.replace_each("\\", "\\\\")
            .replace_each("\"", "\\\"")
            .replace_each("\n", "\\n")
            .replace_each("\r", "\\r")
            .replace_each("\t", "\\t")

    encode_parsed_value : ParsedValue -> Str
    encode_parsed_value = |val| match val {
        JsonStr(s) => "\"${escape_json_str(s)}\""
        JsonInt(n) => n.to_str()
        JsonDecimal(d) => d
        JsonBool(b) => if b { "true" } else { "false" }
        JsonStrList(xs) => {
            inner =
                xs
                |> List.map(|x| "\"${escape_json_str(x)}\"")
                |> Str.join_with(",")
            "[${inner}]"
        }
        JsonRaw(raw_json) => raw_json
    }

    encode_values_object : FormState(Validated) -> Str
    encode_values_object = |FormState.(st)| {
        pairs =
            st.parsed
            |> List.map(|entry| {
                k = escape_json_str(field_key_str(entry.key))
                v = encode_parsed_value(entry.value)
                "\"${k}\":${v}"
            })
            |> Str.join_with(",")
        "{${pairs}}"
    }

    # ONLY accepts `FormState(Validated)` — invalid or unvalidated submissions cannot compile.
    to_submit_payload_json : Str, FormState(Validated) -> Str
    to_submit_payload_json = |outcome, validated| {
        vals_obj = encode_values_object(validated)
        safe_outcome = escape_json_str(outcome)
        "{\"outcome\":\"${safe_outcome}\",\"values\":${vals_obj}}"
    }

    # ONLY accepts `FormState(Validated)` — starts a workflow instance with typed initial_values.
    to_start_payload_json : Str, FormState(Validated) -> Str
    to_start_payload_json = |def_id, validated| {
        vals_obj = encode_values_object(validated)
        safe_def = escape_json_str(def_id)
        "{\"def_id\":\"${safe_def}\",\"initial_values\":${vals_obj}}"
    }

    # --- Pure-Roc Bracket-Aware JSON Decoders (identical behavior in native Roc & JS) ---
    json_unquote : Str -> Str
    json_unquote = |raw| {
        t = raw.trim()
        if t.starts_with("\"") and t.ends_with("\"") {
            inner = t.drop_prefix("\"").drop_suffix("\"")
            inner
                .replace_each("\\n", "\n")
                .replace_each("\\r", "\r")
                .replace_each("\\t", "\t")
                .replace_each("\\\"", "\"")
                .replace_each("\\\\", "\\")
        } else {
            t
        }
    }

    split_top_level : Str, U8 -> List(Str)
    split_top_level = |inner, sep_byte| {
        bytes = inner.to_utf8()
        init_st = {
            depth: 0.U64,
            in_str: False,
            esc: False,
            cur: [],
            parts: [],
        }
        final_st =
            bytes
            |> List.fold(
                init_st,
                |st, b|
                    if st.in_str {
                        next_cur = st.cur.append(b)
                        if st.esc {
                            { ..st, esc: False, cur: next_cur }
                        } else if b == ascii_backslash {
                            { ..st, esc: True, cur: next_cur }
                        } else if b == ascii_quote {
                            { ..st, in_str: False, cur: next_cur }
                        } else {
                            { ..st, cur: next_cur }
                        }
                    } else if b == ascii_quote {
                        { ..st, in_str: True, cur: st.cur.append(b) }
                    } else if b == ascii_lbrace or b == ascii_lbracket {
                        { ..st, depth: st.depth + 1, cur: st.cur.append(b) }
                    } else if b == ascii_rbrace or b == ascii_rbracket {
                        next_d = if st.depth > 0 { st.depth - 1 } else { 0 }
                        { ..st, depth: next_d, cur: st.cur.append(b) }
                    } else if b == sep_byte and st.depth == 0 {
                        chunk = Str.from_utf8_lossy(st.cur).trim()
                        next_parts = if chunk.is_empty() { st.parts } else { st.parts.append(chunk) }
                        { ..st, cur: [], parts: next_parts }
                    } else {
                        { ..st, cur: st.cur.append(b) }
                    },
            )
        tail = Str.from_utf8_lossy(final_st.cur).trim()
        if tail.is_empty() {
            final_st.parts
        } else {
            final_st.parts.append(tail)
        }
    }

    split_first_colon : Str -> Try({ key : Str, raw : Str }, [InvalidEntry])
    split_first_colon = |entry_str| {
        bytes = entry_str.to_utf8()
        init_st = {
            in_str: False,
            esc: False,
            found: False,
            left: [],
            right: [],
        }
        final_st =
            bytes
            |> List.fold(
                init_st,
                |st, b|
                    if st.found {
                        { ..st, right: st.right.append(b) }
                    } else if st.in_str {
                        next_left = st.left.append(b)
                        if st.esc {
                            { ..st, esc: False, left: next_left }
                        } else if b == ascii_backslash {
                            { ..st, esc: True, left: next_left }
                        } else if b == ascii_quote {
                            { ..st, in_str: False, left: next_left }
                        } else {
                            { ..st, left: next_left }
                        }
                    } else if b == ascii_quote {
                        { ..st, in_str: True, left: st.left.append(b) }
                    } else if b == ascii_colon {
                        { ..st, found: True }
                    } else {
                        { ..st, left: st.left.append(b) }
                    },
            )
        if !final_st.found {
            Err(InvalidEntry)
        } else {
            key = json_unquote(Str.from_utf8_lossy(final_st.left))
            raw = Str.from_utf8_lossy(final_st.right).trim()
            Ok({ key, raw })
        }
    }

    json_array_items : Str -> List(Str)
    json_array_items = |raw| {
        t = raw.trim()
        if t.starts_with("[") and t.ends_with("]") {
            inner = t.drop_prefix("[").drop_suffix("]").trim()
            if inner.is_empty() {
                []
            } else {
                split_top_level(inner, ascii_comma)
            }
        } else {
            []
        }
    }

    json_object_entries : Str -> List({ key : Str, raw : Str })
    json_object_entries = |raw| {
        t = raw.trim()
        if t.starts_with("{") and t.ends_with("}") {
            inner = t.drop_prefix("{").drop_suffix("}").trim()
            if inner.is_empty() {
                []
            } else {
                split_top_level(inner, ascii_comma)
                |> List.fold(
                    [],
                    |acc, part| match split_first_colon(part) {
                        Ok(pair) => acc.append(pair)
                        Err(_) => acc
                    },
                )
            }
        } else {
            []
        }
    }

    obj_raw : List({ key : Str, raw : Str }), Str -> Try(Str, [Missing])
    obj_raw = |entries, target|
        entries
        |> List.find_first(|e| e.key == target)
        |> Try.map_ok(|e| e.raw)
        |> Try.map_err(|_| Missing)

    obj_str : List({ key : Str, raw : Str }), Str -> Str
    obj_str = |entries, target| match obj_raw(entries, target) {
        Ok(raw) =>
            if raw == "null" {
                ""
            } else {
                json_unquote(raw)
            }
        Err(_) => ""
    }

    obj_bool : List({ key : Str, raw : Str }), Str, Bool -> Bool
    obj_bool = |entries, target, fallback| match obj_raw(entries, target) {
        Ok(raw) =>
            if raw == "true" {
                True
            } else if raw == "false" {
                False
            } else {
                fallback
            }
        Err(_) => fallback
    }

    obj_u64 : List({ key : Str, raw : Str }), Str, U64 -> U64
    obj_u64 = |entries, target, fallback| match obj_raw(entries, target) {
        Ok(raw) => match parse_u64(raw) {
            Ok(n) => n
            Err(_) => fallback
        }
        Err(_) => fallback
    }

    decode_select_options : Str -> List(SelectOption)
    decode_select_options = |raw_arr|
        json_array_items(raw_arr)
        |> List.fold(
            [],
            |acc, item| {
                t = item.trim()
                if t.starts_with("{") {
                    es = json_object_entries(t)
                    val = obj_str(es, "value")
                    lbl = obj_str(es, "label")
                    if val.is_empty() {
                        acc
                    } else {
                        acc.append({
                            value: val,
                            label: if lbl.is_empty() { val } else { lbl },
                        })
                    }
                } else {
                    v = json_unquote(t)
                    if v.is_empty() { acc } else { acc.append({ value: v, label: v }) }
                }
            },
        )

    decode_field_spec : Str -> Try(FormFieldSpec, Str)
    decode_field_spec = |raw_obj| {
        es = json_object_entries(raw_obj)
        raw_key = obj_str(es, "key")
        match parse_field_key(raw_key) {
            Err(e) => Err(e)
            Ok(key) => {
                raw_label = obj_str(es, "label")
                label = if raw_label.is_empty() { raw_key } else { raw_label }
                help_text = obj_str(es, "help_text")
                required = obj_bool(es, "required", False)
                def_primary = obj_str(es, "default_value")
                default_value = if def_primary.is_empty() { obj_str(es, "default") } else { def_primary }
                kind_str = ascii_lower(obj_str(es, "kind"))
                kind = match kind_str {
                    "integer" => {
                        min_raw = match obj_raw(es, "min") {
                            Ok(r) => Ok(r)
                            Err(_) => obj_raw(es, "min_val")
                        }
                        max_raw = match obj_raw(es, "max") {
                            Ok(r) => Ok(r)
                            Err(_) => obj_raw(es, "max_val")
                        }
                        (has_min, min_val) = match min_raw {
                            Ok(r) => match parse_i64(r) {
                                Ok(v) => (True, v)
                                Err(_) => (False, 0.I64)
                            }
                            Err(_) => (False, 0.I64)
                        }
                        (has_max, max_val) = match max_raw {
                            Ok(r) => match parse_i64(r) {
                                Ok(v) => (True, v)
                                Err(_) => (False, 0.I64)
                            }
                            Err(_) => (False, 0.I64)
                        }
                        Integer({ has_min, min_val, has_max, max_val })
                    }

                    "decimal" => Decimal

                    "boolean" => {
                        tl = obj_str(es, "true_label")
                        fl = obj_str(es, "false_label")
                        Boolean({
                            true_label: if tl.is_empty() { "Yes" } else { tl },
                            false_label: if fl.is_empty() { "No" } else { fl },
                        })
                    }

                    "single_select" => {
                        opts = match obj_raw(es, "options") {
                            Ok(arr) => decode_select_options(arr)
                            Err(_) => []
                        }
                        SingleSelect(opts)
                    }

                    "multi_select" => {
                        opts = match obj_raw(es, "options") {
                            Ok(arr) => decode_select_options(arr)
                            Err(_) => []
                        }
                        MultiSelect(opts)
                    }

                    "date_time" | "datetime" => DateTime

                    "attestation" => {
                        stmt_a = obj_str(es, "statement")
                        stmt = if stmt_a.is_empty() { obj_str(es, "text") } else { stmt_a }
                        Attestation(if stmt.is_empty() { label } else { stmt })
                    }

                    "read_only_context" => {
                        ctx_a = obj_str(es, "value")
                        ctx_b = if ctx_a.is_empty() { obj_str(es, "context") } else { ctx_a }
                        ctx = if ctx_b.is_empty() { default_value } else { ctx_b }
                        ReadOnlyContext(ctx)
                    }

                    "taxonomy_scope" => {
                        c_raw = obj_str(es, "constraint")
                        TaxonomyScope(FormTypes.parse_taxonomy_constraint(c_raw))
                    }

                    "certification_period" => {
                        lo_u64 = obj_u64(es, "min_year", 1000.U64)
                        hi_u64 = obj_u64(es, "max_year", 9999.U64)
                        min_y = match FormTypes.parse_calendar_year_str(lo_u64.to_str()) {
                            Ok(cy) => FormTypes.calendar_year_value(cy)
                            Err(_) => FormTypes.min_calendar_year
                        }
                        max_y = match FormTypes.parse_calendar_year_str(hi_u64.to_str()) {
                            Ok(cy) => FormTypes.calendar_year_value(cy)
                            Err(_) => FormTypes.max_calendar_year
                        }
                        default_current = obj_bool(es, "default_current", True)
                        CertificationPeriod({ min_year: min_y, max_year: max_y, default_current })
                    }

                    "sla_scope" => {
                        source_scope_field = obj_str(es, "source_scope_field")
                        allow_notes = obj_bool(es, "allow_notes", True)
                        SlaScope({ source_scope_field, allow_notes })
                    }

                    "entity_ref" => {
                        allowed_kinds = match obj_raw(es, "allowed_kinds") {
                            Err(_) => []
                            Ok(arr) =>
                                json_array_items(arr)
                                |> List.fold(
                                    [],
                                    |acc, item| match FormTypes.parse_entity_ref_kind(json_unquote(item)) {
                                        Ok(k) => acc.append(k)
                                        Err(_) => acc
                                    },
                                )
                        }
                        EntityRef({ allowed_kinds: allowed_kinds })
                    }

                    "schema_target" => {
                        parent_entity_field = obj_str(es, "parent_entity_field")
                        allow_custom = obj_bool(es, "allow_custom", True)
                        allowed_kinds = match obj_raw(es, "allowed_kinds") {
                            Err(_) => []
                            Ok(arr) =>
                                json_array_items(arr)
                                |> List.fold(
                                    [],
                                    |acc, item| match FormTypes.parse_schema_target_kind(json_unquote(item)) {
                                        Ok(k) => acc.append(k)
                                        Err(_) => acc
                                    },
                                )
                        }
                        SchemaTarget({ parent_entity_field, allowed_kinds, allow_custom })
                    }

                    "classification" => {
                        show_sod_impact = obj_bool(es, "show_sod_impact", True)
                        allowed_tiers = match obj_raw(es, "allowed_tiers") {
                            Err(_) => []
                            Ok(arr) =>
                                json_array_items(arr)
                                |> List.fold(
                                    [],
                                    |acc, item| match FormTypes.parse_classification(json_unquote(item)) {
                                        Ok(t) => acc.append(t)
                                        Err(_) => acc
                                    },
                                )
                        }
                        Classification({ allowed_tiers, show_sod_impact })
                    }

                    "bounded_measure" => {
                        mk_raw = obj_str(es, "measure_kind")
                        measure_kind = FormTypes.parse_measure_kind(mk_raw)
                        min_val = obj_u64(es, "min", 0.U64)
                        max_val = obj_u64(es, "max", 0.U64)
                        presets = match obj_raw(es, "presets") {
                            Err(_) => []
                            Ok(arr) =>
                                json_array_items(arr)
                                |> List.fold(
                                    [],
                                    |acc, item| match parse_u64(json_unquote(item)) {
                                        Ok(n) => acc.append(n)
                                        Err(_) => acc
                                    },
                                )
                        }
                        BoundedMeasure({ measure_kind, min_val, max_val, presets })
                    }

                    "sla_target" => SlaTarget({
                        parent_entity_field: obj_str(es, "parent_entity_field"),
                        property_field: obj_str(es, "property_field"),
                        compare_against_field: obj_str(es, "compare_against_field"),
                        sync_weakened_field: obj_str(es, "sync_weakened_field"),
                    })

                    "semver" => SemVer({
                        allow_prerelease: obj_bool(es, "allow_prerelease", True),
                    })

                    "partition_key" => PartitionKey({
                        parent_dataset_field: obj_str(es, "parent_dataset_field"),
                    })

                    "slice_ref" => SliceRef

                    "delegation_ref" => {
                        r_raw = obj_str(es, "role")
                        DelegationRef({
                            role: if r_raw.is_empty() { "agent_id" } else { r_raw },
                            linked_field: obj_str(es, "linked_field"),
                        })
                    }

                    "action_scopes" => ActionScopes

                    _ => {
                        min_len = obj_u64(es, "min_len", 0.U64)
                        max_len = obj_u64(es, "max_len", 0.U64)
                        multiline = obj_bool(es, "multiline", False)
                        Text({ min_len, max_len, multiline })
                    }
                }
                vw_field_a = obj_str(es, "visible_when_field")
                vw_eq_a = obj_str(es, "visible_when_equals")
                vw_lbl_a = obj_str(es, "branch_label")
                (visible_when_field, visible_when_equals, branch_label) =
                    if !vw_field_a.is_empty() {
                        (vw_field_a, if vw_eq_a.is_empty() { "true" } else { vw_eq_a }, vw_lbl_a)
                    } else {
                        match obj_raw(es, "visible_when") {
                            Ok(vw_raw) => {
                                vwe = json_object_entries(vw_raw)
                                vf = obj_str(vwe, "field")
                                ve = obj_str(vwe, "equals")
                                vl = obj_str(vwe, "branch_label")
                                (vf, if ve.is_empty() { "true" } else { ve }, vl)
                            }
                            Err(_) => ("", "", "")
                        }
                    }
                Ok({
                    key,
                    label,
                    help_text,
                    required,
                    default_value,
                    visible_when_field,
                    visible_when_equals,
                    branch_label,
                    kind,
                })
            }
        }
    }

    decode_schema_json : Str -> Try(FormSchema, Str)
    decode_schema_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            Err("Schema JSON must be an object")
        } else {
            es = json_object_entries(t)
            raw_id_a = obj_str(es, "id")
            raw_id = if raw_id_a.is_empty() { obj_str(es, "schema_id") } else { raw_id_a }
            schema_id_res =
                if raw_id.is_empty() {
                    parse_schema_id("default-workflow-form")
                } else {
                    parse_schema_id(raw_id)
                }
            match schema_id_res {
                Err(e) => Err(e)
                Ok(id) => {
                    title = obj_str(es, "title")
                    description = obj_str(es, "description")
                    fields = match obj_raw(es, "fields") {
                        Ok(arr) =>
                            json_array_items(arr)
                            |> List.fold(
                                [],
                                |acc, item| match decode_field_spec(item) {
                                    Ok(spec) => acc.append(spec)
                                    Err(_) => acc
                                },
                            )
                        Err(_) => []
                    }
                    Ok({ id, title, description, fields })
                }
            }
        }
    }

    normalize_initial_object : Str -> Str
    normalize_initial_object = |raw_obj| {
        es = json_object_entries(raw_obj)
        lvl = obj_str(es, "level")
        dom_id = obj_str(es, "domain_id")
        sub_id = obj_str(es, "sub_domain_id")
        lbl = obj_str(es, "label")
        yr = match obj_raw(es, "year") {
            Ok(v) => json_unquote(v)
            Err(_) => ""
        }
        qtr = obj_str(es, "quarter")
        if !yr.is_empty() and !qtr.is_empty() {
            "${yr}-${qtr}"
        } else if !lvl.is_empty() and !dom_id.is_empty() {
            wire =
                if lvl == "sub_domain" and !sub_id.is_empty() {
                    "sub_domain:${dom_id}:${sub_id}"
                } else {
                    "domain:${dom_id}"
                }
            if lbl.is_empty() { wire } else { "${wire}::${lbl}" }
        } else {
            match obj_raw(es, "targets") {
                Ok(tarr) => {
                    entries_str =
                        json_array_items(tarr)
                        |> List.keep_if(|item| item.trim().starts_with("{"))
                        |> List.map(|item| {
                            te = json_object_entries(item)
                            ak = obj_str(te, "asset_kind")
                            aid = obj_str(te, "asset_id")
                            slas_raw = match obj_raw(te, "sla_dimensions") {
                                Ok(v) => Ok(v)
                                Err(_) => obj_raw(te, "slas")
                            }
                            slas_joined = match slas_raw {
                                Ok(sarr) =>
                                    json_array_items(sarr)
                                    |> List.map(json_unquote)
                                    |> Str.join_with("+")
                                Err(_) => ""
                            }
                            "${ak}|${aid}|${slas_joined}"
                        })
                        |> Str.join_with(";")
                    notes = obj_str(es, "additional_notes")
                    if notes.is_empty() {
                        entries_str
                    } else {
                        "${entries_str}||${notes}"
                    }
                }
                Err(_) => if lbl.is_empty() { raw_obj } else { lbl }
            }
        }
    }

    decode_initial_values_json : Str -> List({ key : Str, raw : Str })
    decode_initial_values_json = |raw| {
        t = raw.trim()
        if !t.starts_with("{") {
            []
        } else {
            json_object_entries(t)
            |> List.map(|pair| {
                clean_val =
                    if pair.raw == "null" {
                        ""
                    } else if pair.raw.starts_with("{") {
                        normalize_initial_object(pair.raw)
                    } else if pair.raw.starts_with("[") {
                        json_array_items(pair.raw)
                        |> List.map(json_unquote)
                        |> Str.join_with(",")
                    } else {
                        json_unquote(pair.raw)
                    }
                { key: pair.key, raw: clean_val }
            })
        }
    }

    decode_actions_json : Str -> List(TaskActionSpec)
    decode_actions_json = |raw| {
        t = raw.trim()
        items =
            if t.starts_with("[") {
                json_array_items(t)
            } else if t.starts_with("{") {
                es = json_object_entries(t)
                match obj_raw(es, "actions") {
                    Ok(arr) => json_array_items(arr)
                    Err(_) => []
                }
            } else {
                []
            }
        items
        |> List.fold(
            [],
            |acc, item| {
                es = json_object_entries(item)
                outcome = obj_str(es, "outcome")
                if outcome.is_empty() {
                    acc
                } else {
                    raw_label = obj_str(es, "label")
                    raw_style = obj_str(es, "style")
                    acc.append({
                        outcome,
                        label: if raw_label.is_empty() { outcome } else { raw_label },
                        style: if raw_style.is_empty() { "default" } else { raw_style },
                        requires_valid_form: obj_bool(es, "requires_valid_form", True),
                    })
                }
            },
        )
    }
}

# Test 1: Boundary parsers for opaque nominal newtypes (`TaskId`, `FieldKey`, `FormSchemaId`).
expect {
    ok_task = match PorticoWorkflow.parse_task_id("TASK-2026-001") {
        Ok(tid) => PorticoWorkflow.task_id_str(tid) == "TASK-2026-001"
        Err(_) => False
    }
    bad_task_empty = match PorticoWorkflow.parse_task_id("   ") {
        Err(_) => True
        Ok(_) => False
    }
    bad_task_space = match PorticoWorkflow.parse_task_id("TASK 001") {
        Err(_) => True
        Ok(_) => False
    }
    ok_key = match PorticoWorkflow.parse_field_key("grant_days") {
        Ok(k) => PorticoWorkflow.field_key_str(k) == "grant_days"
        Err(_) => False
    }
    bad_key_digit = match PorticoWorkflow.parse_field_key("1invalid") {
        Err(_) => True
        Ok(_) => False
    }
    ok_schema = match PorticoWorkflow.parse_schema_id("portico/access-approval:v1") {
        Ok(sid) => PorticoWorkflow.schema_id_str(sid) == "portico/access-approval:v1"
        Err(_) => False
    }
    ok_task and bad_task_empty and bad_task_space and ok_key and bad_key_digit and ok_schema
}

# Test 2: Invalid form stays `Err(FormState(Dirty))` with field-level errors for every failing rule.
expect {
    schema_json = "{\"id\":\"approval-v1\",\"title\":\"Access Approval\",\"description\":\"Review request\",\"fields\":[{\"key\":\"dataset\",\"label\":\"Dataset\",\"kind\":\"read_only_context\",\"value\":\"caspian.trades\"},{\"key\":\"notes\",\"label\":\"Review Notes\",\"kind\":\"text\",\"required\":true,\"min_len\":5,\"max_len\":100,\"multiline\":true},{\"key\":\"days\",\"label\":\"Duration Days\",\"kind\":\"integer\",\"required\":true,\"min\":1,\"max\":90},{\"key\":\"tier\",\"label\":\"Tier\",\"kind\":\"single_select\",\"required\":true,\"options\":[{\"value\":\"read\",\"label\":\"Read\"},{\"value\":\"write\",\"label\":\"Write\"}]},{\"key\":\"attest\",\"label\":\"Attest\",\"kind\":\"attestation\",\"required\":true,\"statement\":\"I verify SoD compliance.\"}]}"
    match PorticoWorkflow.decode_schema_json(schema_json) {
        Err(_) => False
        Ok(schema) => {
            dirty0 = PorticoWorkflow.init_dirty(schema, [
                { key: "notes", raw: "ok" },
                { key: "days", raw: "120" },
                { key: "tier", raw: "admin" },
                { key: "attest", raw: "false" },
            ])
            match PorticoWorkflow.parse_form(schema, dirty0) {
                Ok(_) => False
                Err(invalid_dirty) => {
                    errs = PorticoWorkflow.form_errors(invalid_dirty)
                    notes_err = match PorticoWorkflow.field_error(invalid_dirty, "notes") {
                        Ok(m) => m.contains("at least 5")
                        Err(_) => False
                    }
                    days_err = match PorticoWorkflow.field_error(invalid_dirty, "days") {
                        Ok(m) => m.contains("at most 90")
                        Err(_) => False
                    }
                    tier_err = match PorticoWorkflow.field_error(invalid_dirty, "tier") {
                        Ok(m) => m.contains("not a valid option")
                        Err(_) => False
                    }
                    attest_err = match PorticoWorkflow.field_error(invalid_dirty, "attest") {
                        Ok(m) => m.contains("confirmed")
                        Err(_) => False
                    }
                    errs.len() == 4 and notes_err and days_err and tier_err and attest_err
                }
            }
        }
    }
}

# Test 3: Valid form transitions `FormState(Dirty)` -> `Ok(FormState(Validated))` and emits properly typed JSON.
expect {
    schema_json = "{\"id\":\"approval-v1\",\"title\":\"Access Approval\",\"description\":\"Review request\",\"fields\":[{\"key\":\"dataset\",\"label\":\"Dataset\",\"kind\":\"read_only_context\",\"value\":\"caspian.trades\"},{\"key\":\"notes\",\"label\":\"Review Notes\",\"kind\":\"text\",\"required\":true,\"min_len\":5,\"max_len\":100},{\"key\":\"days\",\"label\":\"Duration Days\",\"kind\":\"integer\",\"required\":true,\"min\":1,\"max\":90},{\"key\":\"risk\",\"label\":\"Risk Score\",\"kind\":\"decimal\",\"required\":true},{\"key\":\"notify\",\"label\":\"Notify\",\"kind\":\"boolean\",\"true_label\":\"Yes\",\"false_label\":\"No\"},{\"key\":\"tier\",\"label\":\"Tier\",\"kind\":\"single_select\",\"required\":true,\"options\":[{\"value\":\"read\",\"label\":\"Read\"},{\"value\":\"write\",\"label\":\"Write\"}]},{\"key\":\"attest\",\"label\":\"Attest\",\"kind\":\"attestation\",\"required\":true,\"statement\":\"I verify SoD compliance.\"}]}"
    match PorticoWorkflow.decode_schema_json(schema_json) {
        Err(_) => False
        Ok(schema) => {
            dirty0 = PorticoWorkflow.init_dirty(schema, [])
            dirty1 =
                dirty0
                |> PorticoWorkflow.set_entry_str("notes", "Approved for \"Q4\" audit")
                |> PorticoWorkflow.set_entry_str("days", "30")
                |> PorticoWorkflow.set_entry_str("risk", "0.25")
                |> PorticoWorkflow.set_entry_str("notify", "true")
                |> PorticoWorkflow.set_entry_str("tier", "read")
                |> PorticoWorkflow.set_entry_str("attest", "true")
            match PorticoWorkflow.parse_form(schema, dirty1) {
                Err(_) => False
                Ok(validated) => {
                    payload = PorticoWorkflow.to_submit_payload_json("approve", validated)
                    expected = "{\"outcome\":\"approve\",\"values\":{\"notes\":\"Approved for \\\"Q4\\\" audit\",\"days\":30,\"risk\":0.25,\"notify\":true,\"tier\":\"read\",\"attest\":true}}"
                    PorticoWorkflow.form_errors(validated).is_empty() and payload == expected
                }
            }
        }
    }
}

# Test 4: Actions JSON, Initial Values JSON, and TaskLifecycle ADT helpers.
expect {
    actions = PorticoWorkflow.decode_actions_json("[{\"outcome\":\"approve\",\"label\":\"Approve\",\"style\":\"primary\",\"requires_valid_form\":true},{\"outcome\":\"reject\",\"label\":\"Reject\",\"style\":\"danger\",\"requires_valid_form\":false}]")
    vals = PorticoWorkflow.decode_initial_values_json("{\"days\":14,\"notify\":true,\"notes\":\"Initial note\"}")
    lc_open = match PorticoWorkflow.parse_lifecycle("Open") {
        Ok(Open) => !PorticoWorkflow.is_terminal_lifecycle(Open)
        _ => False
    }
    lc_done = match PorticoWorkflow.parse_lifecycle("completed") {
        Ok(Completed) => PorticoWorkflow.is_terminal_lifecycle(Completed) and PorticoWorkflow.lifecycle_str(Completed) == "completed"
        _ => False
    }
    actions.len() == 2 and vals.len() == 3 and lc_open and lc_done
}

# Test 5: Edge cases — MultiSelect, DateTime, Decimal, negative Integer bounds, and Text max_len.
expect {
    schema_json = "{\"id\":\"risk-review-v1\",\"title\":\"Risk Review\",\"description\":\"Advanced fields\",\"fields\":[{\"key\":\"summary\",\"label\":\"Summary\",\"kind\":\"text\",\"required\":true,\"min_len\":2,\"max_len\":10},{\"key\":\"delta\",\"label\":\"Delta\",\"kind\":\"integer\",\"required\":true,\"min\":-10,\"max\":10},{\"key\":\"ratio\",\"label\":\"Ratio\",\"kind\":\"decimal\",\"required\":true},{\"key\":\"regions\",\"label\":\"Regions\",\"kind\":\"multi_select\",\"required\":true,\"options\":[{\"value\":\"us\",\"label\":\"US\"},{\"value\":\"eu\",\"label\":\"EU\"}]},{\"key\":\"due_at\",\"label\":\"Due At\",\"kind\":\"date_time\",\"required\":true}]}"
    match PorticoWorkflow.decode_schema_json(schema_json) {
        Err(_) => False
        Ok(schema) => {
            bad = PorticoWorkflow.init_dirty(schema, [
                { key: "summary", raw: "way too long summary text" },
                { key: "delta", raw: "-25" },
                { key: "ratio", raw: "abc" },
                { key: "regions", raw: "us, apac" },
                { key: "due_at", raw: "tomorrow" },
            ])
            bad_ok = match PorticoWorkflow.parse_form(schema, bad) {
                Ok(_) => False
                Err(d) => PorticoWorkflow.form_errors(d).len() == 5
            }
            good = PorticoWorkflow.init_dirty(schema, [
                { key: "summary", raw: "Looks ok" },
                { key: "delta", raw: "-5" },
                { key: "ratio", raw: "-3.14" },
                { key: "regions", raw: "us, eu" },
                { key: "due_at", raw: "2026-12-31T23:59:59Z" },
            ])
            good_ok = match PorticoWorkflow.parse_form(schema, good) {
                Err(_) => False
                Ok(v) => {
                    json = PorticoWorkflow.to_submit_payload_json("escalate", v)
                    json == "{\"outcome\":\"escalate\",\"values\":{\"summary\":\"Looks ok\",\"delta\":-5,\"ratio\":-3.14,\"regions\":[\"us\",\"eu\"],\"due_at\":\"2026-12-31T23:59:59Z\"}}"
                }
            }
            bad_ok and good_ok
        }
    }
}

# Test 6: Phase 1 Typed ADT fields — TaxonomyScope, CertificationPeriod, SlaScope + start payload + object hydration.
expect {
    schema_json = "{\"id\":\"domain_cert_start\",\"title\":\"Start Domain SLA Certification\",\"description\":\"Typed certification start\",\"fields\":[{\"key\":\"domain_name\",\"label\":\"Domain / Sub-Domain\",\"kind\":\"taxonomy_scope\",\"required\":true,\"constraint\":\"domain_or_sub_domain\"},{\"key\":\"period\",\"label\":\"Certification Period\",\"kind\":\"certification_period\",\"required\":true,\"min_year\":2024,\"max_year\":2030,\"default_current\":true},{\"key\":\"scope_notes\",\"label\":\"Certification Scope\",\"kind\":\"sla_scope\",\"required\":true,\"source_scope_field\":\"domain_name\",\"allow_notes\":true}]}"
    match PorticoWorkflow.decode_schema_json(schema_json) {
        Err(_) => False
        Ok(schema) => {
            bad = PorticoWorkflow.init_dirty(schema, [
                { key: "domain_name", raw: "" },
                { key: "period", raw: "2020-Q4" },
                { key: "scope_notes", raw: "" },
            ])
            bad_ok = match PorticoWorkflow.parse_form(schema, bad) {
                Ok(_) => False
                Err(d) => PorticoWorkflow.form_errors(d).len() == 3
            }

            hydrated_vals = PorticoWorkflow.decode_initial_values_json("{\"domain_name\":{\"level\":\"domain\",\"domain_id\":\"ig\",\"label\":\"Investment Group (IG)\"},\"period\":{\"year\":2026,\"quarter\":\"Q4\",\"label\":\"2026-Q4\"},\"scope_notes\":{\"targets\":[{\"asset_kind\":\"dataset\",\"asset_id\":\"caspian.trades\",\"slas\":[\"freshness\",\"completeness\"]}],\"additional_notes\":\"Q4 audit\"}}")
            good = PorticoWorkflow.init_dirty(schema, hydrated_vals)
            good_ok = match PorticoWorkflow.parse_form(schema, good) {
                Err(_) => False
                Ok(v) => {
                    start_json = PorticoWorkflow.to_start_payload_json("domain_sla_attestation", v)
                    start_json.contains("\"def_id\":\"domain_sla_attestation\"")
                        and start_json.contains("\"domain_id\":\"ig\"")
                        and start_json.contains("\"year\":2026")
                        and start_json.contains("\"quarter\":\"Q4\"")
                        and start_json.contains("\"asset_id\":\"caspian.trades\"")
                }
            }
            bad_ok and good_ok
        }
    }
}

# Test 7: Phase 2 Typed ADT fields — EntityRef, SchemaTarget, Classification, BoundedMeasure.
expect {
    schema_json = "{\"id\":\"schema_change_start\",\"title\":\"Propose Schema Change\",\"description\":\"Phase 2 typed ADTs\",\"fields\":[{\"key\":\"dataset\",\"label\":\"Dataset\",\"kind\":\"entity_ref\",\"required\":true,\"allowed_kinds\":[\"dataset\"]},{\"key\":\"column_name\",\"label\":\"Column\",\"kind\":\"schema_target\",\"required\":true,\"parent_entity_field\":\"dataset\",\"allowed_kinds\":[\"column\"],\"allow_custom\":true},{\"key\":\"tier\",\"label\":\"Classification\",\"kind\":\"classification\",\"required\":true,\"allowed_tiers\":[\"INTERNAL\",\"CONFIDENTIAL\"],\"show_sod_impact\":true},{\"key\":\"ttl_days\",\"label\":\"TTL\",\"kind\":\"bounded_measure\",\"required\":true,\"measure_kind\":\"duration_days\",\"min\":1,\"max\":365,\"presets\":[7,30,90]}]}"
    match PorticoWorkflow.decode_schema_json(schema_json) {
        Err(_) => False
        Ok(schema) => {
            bad = PorticoWorkflow.init_dirty(schema, [
                { key: "dataset", raw: "urn:semantic:not-a-dataset" },
                { key: "column_name", raw: "bad col!" },
                { key: "tier", raw: "PUBLIC" },
                { key: "ttl_days", raw: "500" },
            ])
            bad_ok = match PorticoWorkflow.parse_form(schema, bad) {
                Ok(_) => False
                Err(d) => PorticoWorkflow.form_errors(d).len() == 4
            }
            good = PorticoWorkflow.init_dirty(schema, [
                { key: "dataset", raw: "dataset:caspian.trades" },
                { key: "column_name", raw: "column:fee_bps" },
                { key: "tier", raw: "CONFIDENTIAL" },
                { key: "ttl_days", raw: "30" },
            ])
            good_ok = match PorticoWorkflow.parse_form(schema, good) {
                Err(_) => False
                Ok(v) => {
                    payload = PorticoWorkflow.to_start_payload_json("schema_change_review", v)
                    payload == "{\"def_id\":\"schema_change_review\",\"initial_values\":{\"dataset\":\"caspian.trades\",\"column_name\":\"fee_bps\",\"tier\":\"CONFIDENTIAL\",\"ttl_days\":30}}"
                }
            }
            bad_ok and good_ok
        }
    }
}
