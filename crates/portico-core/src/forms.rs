//! Declarative typed forms mapped bidirectionally to workflow state.
//!
//! Implements "parse, don't validate" with compile-time typestate:
//! - Untrusted JSON form submissions MUST be parsed through [`FormSchema::parse_submission_json`]
//!   into a [`ParsedFormSubmission<Validated>`] before workflow transitions can accept them.
//! - [`StateBinding`] declaratively projects workflow state into form inputs
//!   ([`FormSchema::hydrate_from_state_json`]) and commits validated submissions back into
//!   workflow state ([`FormSchema::apply_submission_to_state_json`]).

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use crate::generated::form_types::{
    self as dft, AssetRef, BoundedMeasure, CertificationPeriod, CertificationScope,
    DataClassification as FormDataClassification, DelegationRef, EntityRefKind, MeasureKind,
    PartitionKey, SchemaTarget, SchemaTargetKind, SemVerValue, SlaTargetValue, SliceRef,
    TaxonomyScope, TaxonomySelectConstraint,
};
use crate::json::JsonValue;
use crate::types::{FieldKey, FormSchemaId, StatePath};

/// Zero-sized typestate marker proving a form submission has passed [`FormSchema`] parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validated;

/// Declarative schema for a typed workflow or portal form.
#[derive(Debug, Clone, PartialEq)]
pub struct FormSchema {
    /// Validated schema identifier.
    pub id: FormSchemaId,
    /// Human-readable form title.
    pub title: String,
    /// Explanatory subtitle or instructions.
    pub description: String,
    /// Ordered field specifications.
    pub fields: Vec<FormFieldSpec>,
}

/// Specification of a single field inside a [`FormSchema`].
#[derive(Debug, Clone, PartialEq)]
pub struct FormFieldSpec {
    /// Unique field key within the form.
    pub key: FieldKey,
    /// Human-readable field label.
    pub label: String,
    /// Optional guidance displayed beneath the input.
    pub help_text: String,
    /// Strongly typed input kind and constraints.
    pub kind: FieldKind,
    /// Whether a value is mandatory on submission.
    pub required: bool,
    /// Bidirectional binding to workflow state JSON.
    pub binding: StateBinding,
}

/// Declarative read/write mapping between a form field and workflow `state_json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateBinding {
    /// Optional dotted path read from workflow state to hydrate the form.
    pub read_from: Option<StatePath>,
    /// Optional dotted path written into workflow state when a validated submission commits.
    pub write_to: Option<StatePath>,
}

/// Selectable option for [`FieldKind::SingleSelect`] and [`FieldKind::MultiSelect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    /// Canonical machine value stored in workflow state.
    pub value: String,
    /// Human-readable display label.
    pub label: String,
}

/// Algebraic Data Type describing all supported typed form fields.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldKind {
    /// Single-line or multi-line UTF-8 text input with character length bounds.
    Text {
        /// Minimum character length (inclusive).
        min_len: usize,
        /// Maximum character length (inclusive; `0` means unbounded).
        max_len: usize,
        /// Whether to render as a multiline `<textarea>`.
        multiline: bool,
    },
    /// Signed 64-bit integer input with optional inclusive bounds and unit suffix.
    Integer {
        /// Optional minimum value (inclusive).
        min: Option<i64>,
        /// Optional maximum value (inclusive).
        max: Option<i64>,
        /// Optional display unit (e.g. `"days"`, `"rows"`).
        unit: Option<String>,
    },
    /// Floating-point decimal input with scale precision and optional unit suffix.
    Decimal {
        /// Optional minimum value (inclusive).
        min: Option<f64>,
        /// Optional maximum value (inclusive).
        max: Option<f64>,
        /// Maximum allowed fractional decimal digits.
        scale: u8,
        /// Optional display unit (e.g. `"bps"`, `"%"`).
        unit: Option<String>,
    },
    /// Explicit boolean toggle with domain labels.
    Boolean {
        /// Label when `true`.
        true_label: String,
        /// Label when `false`.
        false_label: String,
    },
    /// Single choice from a closed set of [`SelectOption`]s.
    SingleSelect {
        /// Allowed options.
        options: Vec<SelectOption>,
    },
    /// Multi-choice selection from a closed set of [`SelectOption`]s with cardinality bounds.
    MultiSelect {
        /// Allowed options.
        options: Vec<SelectOption>,
        /// Minimum number of selected items.
        min_items: usize,
        /// Optional maximum number of selected items.
        max_items: Option<usize>,
    },
    /// ISO-8601 UTC timestamp (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MMZ`, or `YYYY-MM-DDTHH:MM:SSZ`).
    DateTime {
        /// When `true`, timestamp MUST be strictly greater than `now_unix_secs`.
        must_be_future: bool,
    },
    /// Compliance / governance attestation checkbox (when `required: true`, MUST parse as `true`).
    Attestation {
        /// Attestation statement presented to the actor.
        statement: String,
    },
    /// Read-only projection of existing workflow state displayed for reviewer context.
    ReadOnlyContext {
        /// Display hint (e.g. `"text"`, `"badge"`, `"code"`, `"json"`).
        format: String,
    },
    /// Hierarchical Domain / Sub-Domain taxonomy selector bound to `PortalTaxonomyStore`.
    TaxonomyScope {
        /// Allowed hierarchy selection level (`DomainOnly`, `SubDomainOnly`, `DomainOrSubDomain`).
        constraint: TaxonomySelectConstraint,
    },
    /// Constrained calendar year (`1000..=9999`) + calendar quarter (`Q1..Q4`) selector.
    CertificationPeriod {
        /// Optional inclusive minimum calendar year (within `1000..=9999`).
        min_year: Option<u16>,
        /// Optional inclusive maximum calendar year (within `1000..=9999`).
        max_year: Option<u16>,
        /// When `true`, UI defaults to the current calendar year and quarter.
        default_current: bool,
    },
    /// Cascading multi-select checklist of datasets/products and their ODCS SLA dimensions,
    /// dynamically scoped to the selected `source_scope_field` (`TaxonomyScope`).
    SlaScope {
        /// Field key of the parent `TaxonomyScope` field this checklist cascades from.
        source_scope_field: Option<FieldKey>,
        /// Whether to include an optional supplementary review-notes input.
        allow_notes: bool,
    },
    /// Searchable governed asset / contract / product / semantic-model reference (`AssetRef`).
    EntityRef {
        /// Permitted entity kinds (empty = all kinds permitted).
        allowed_kinds: Vec<EntityRefKind>,
    },
    /// Cascading physical column, semantic metric, or semantic entity selector (`SchemaTarget`).
    SchemaTarget {
        /// Parent `EntityRef` field key this picker cascades from.
        parent_entity_field: Option<FieldKey>,
        /// Permitted target kinds (empty = all kinds permitted).
        allowed_kinds: Vec<SchemaTargetKind>,
        /// Allow typing a new/custom identifier (e.g. proposing a new physical column).
        allow_custom: bool,
    },
    /// 4-tier data sensitivity classification selector (`DataClassification`) with `SoD` callout.
    Classification {
        /// Permitted tiers (empty = all 4 tiers permitted).
        allowed_tiers: Vec<FormDataClassification>,
        /// Whether to display live `SoD` / Cedar CLS impact guidance inline.
        show_sod_impact: bool,
    },
    /// Domain-bounded numeric measure (`Percentage`, `DurationDays`, `DurationHours`, `KAnonymity`)
    /// with 1-click preset pills and threshold badges.
    BoundedMeasure {
        /// Semantic unit/measure category.
        measure_kind: MeasureKind,
        /// Inclusive minimum value.
        min: u64,
        /// Inclusive maximum value (`0` = unbounded above, except `Percentage` capped at 100).
        max: u64,
        /// Quick-select preset values surfaced as clickable pills.
        presets: Vec<u64>,
    },
    /// Structured ODCS SLA target value (`15 minutes`, `500 ms`, `99.95%`) with optional
    /// deterministic weakening comparison against another field.
    SlaTarget {
        /// Parent asset/contract `EntityRef` field used to hydrate current SLA targets.
        parent_entity_field: Option<FieldKey>,
        /// Field key holding the SLA dimension (`freshness`, `availability`, `latency`, `retention`).
        property_field: Option<FieldKey>,
        /// Optional baseline field key to compare against via pure `is_sla_weakened`.
        compare_against_field: Option<FieldKey>,
        /// Optional boolean field key auto-synchronized when SLA weakening is detected.
        sync_weakened_field: Option<FieldKey>,
    },
    /// Semantic version input (`SemVerValue`) with 1-click `+Patch` / `+Minor` / `+Major` bump controls.
    SemVer {
        /// Whether pre-release suffixes (e.g. `-rc1`) are allowed.
        allow_prerelease: bool,
    },
    /// Dataset exchange venue or partition key selector (`PartitionKey`).
    PartitionKey {
        /// Optional parent dataset field key for contextual venue suggestions.
        parent_dataset_field: Option<FieldKey>,
    },
    /// Live vertical slice selector hydrated from `SliceRegistry` (`SliceRef`).
    SliceRef,
    /// Live AI agent or OBO delegation reference hydrated from active OBO delegations (`DelegationRef`).
    DelegationRef {
        /// Which identifier this picker binds (`"agent_id"` or `"delegation_id"`).
        role: String,
        /// Optional sibling field auto-populated when a delegation is chosen.
        linked_field: Option<FieldKey>,
    },
    /// Interactive Cedar `Action::*` OBO scope checklist with optional summary notes.
    ActionScopes,
    /// Progressive-disclosure conditional wrapper: only visible and validated when
    /// `when_field` equals `when_equals` (e.g. `"true"`).
    Conditional {
        /// Toggle field key controlling visibility.
        when_field: FieldKey,
        /// Value of `when_field` that reveals and activates this field.
        when_equals: String,
        /// Optional human-readable branch/section badge.
        branch_label: String,
        /// Underlying typed [`FieldKind`] active when visible.
        inner: Box<FieldKind>,
    },
}

/// Strongly typed field value produced by [`FormSchema::parse_submission_json`].
#[derive(Debug, Clone, PartialEq)]
pub enum TypedFieldValue {
    /// Validated text value.
    Text(String),
    /// Validated integer value.
    Integer(i64),
    /// Validated decimal value.
    Decimal(f64),
    /// Validated boolean value.
    Boolean(bool),
    /// Validated single-select option value.
    SingleChoice(String),
    /// Validated multi-select option values.
    MultiChoice(Vec<String>),
    /// Validated ISO-8601 date/time string.
    DateTime(String),
    /// Validated attestation boolean.
    Attested(bool),
    /// Validated hierarchical Domain or Sub-Domain scope with human-readable label.
    TaxonomyScope {
        /// Validated Roc/Rust `TaxonomyScope` ADT.
        scope: TaxonomyScope,
        /// Display label (e.g. `"Investment Group (IG) / Market Execution & Analytics"`).
        label: String,
    },
    /// Validated `(CalendarYear, Quarter)` certification period (`1000..=9999`, `Q1..Q4`).
    CertificationPeriod(CertificationPeriod),
    /// Validated non-empty list of governed assets and their selected SLA dimensions.
    SlaScope(CertificationScope),
    /// Validated governed entity reference (`AssetRef`).
    EntityRef(AssetRef),
    /// Validated physical column / semantic metric / entity reference (`SchemaTarget`).
    SchemaTarget(SchemaTarget),
    /// Validated data sensitivity tier (`DataClassification`).
    Classification(FormDataClassification),
    /// Validated bounded numeric measure (`BoundedMeasure`).
    BoundedMeasure(BoundedMeasure),
    /// Validated SLA target measurement (`SlaTargetValue`).
    SlaTarget(SlaTargetValue),
    /// Validated semantic version (`SemVerValue`).
    SemVer(SemVerValue),
    /// Validated venue or partition key (`PartitionKey`).
    PartitionKey(PartitionKey),
    /// Validated vertical slice identifier (`SliceRef`).
    SliceRef(SliceRef),
    /// Validated AI agent or OBO delegation identifier (`DelegationRef`).
    DelegationRef(DelegationRef),
}

impl TypedFieldValue {
    /// Converts this typed field value into a [`JsonValue`] for state patching and storage.
    #[allow(clippy::cast_precision_loss)]
    pub fn to_json_value(&self) -> JsonValue {
        match self {
            Self::Text(s) | Self::SingleChoice(s) | Self::DateTime(s) => {
                JsonValue::String(s.clone())
            }
            Self::Integer(n) => JsonValue::Number(*n as f64),
            Self::Decimal(d) => JsonValue::Number(*d),
            Self::Boolean(b) | Self::Attested(b) => JsonValue::Bool(*b),
            Self::MultiChoice(items) => {
                JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
            }
            Self::TaxonomyScope { scope, label } => {
                let raw = dft::taxonomy_scope_to_json(scope.clone(), label.clone());
                JsonValue::parse(&raw).unwrap_or_else(|_| JsonValue::String(label.clone()))
            }
            Self::CertificationPeriod(period) => {
                let raw = dft::period_to_json(period.clone());
                JsonValue::parse(&raw)
                    .unwrap_or_else(|_| JsonValue::String(dft::format_period(period.clone())))
            }
            Self::SlaScope(scope) => {
                let raw = dft::certification_scope_to_json(scope.clone());
                JsonValue::parse(&raw).unwrap_or_else(|_| {
                    JsonValue::String(dft::format_certification_scope_wire(scope.clone()))
                })
            }
            Self::EntityRef(asset_ref) => {
                JsonValue::String(dft::asset_ref_id(asset_ref.clone()))
            }
            Self::SchemaTarget(target) => {
                JsonValue::String(dft::schema_target_id(target.clone()))
            }
            Self::Classification(tier) => {
                JsonValue::String(dft::classification_to_str(tier.clone()))
            }
            Self::BoundedMeasure(measure) => {
                JsonValue::Number(dft::bounded_measure_value(measure.clone()) as f64)
            }
            Self::SlaTarget(target) => {
                JsonValue::String(dft::sla_target_display(target.clone()))
            }
            Self::SemVer(ver) => JsonValue::String(dft::format_semver(ver.clone())),
            Self::PartitionKey(pk) => JsonValue::String(dft::partition_key_str(pk.clone())),
            Self::SliceRef(sr) => JsonValue::String(dft::slice_ref_str(sr.clone())),
            Self::DelegationRef(dr) => JsonValue::String(dft::delegation_ref_str(dr.clone())),
        }
    }
}

/// Validation failure reported for a specific field during submission parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldValidationError {
    /// Field key that failed validation.
    pub field: FieldKey,
    /// Human-readable validation failure reason.
    pub message: String,
}

impl fmt::Display for FieldValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for FieldValidationError {}

/// Error returned when parsing a [`FormSchema`] from JSON fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormError {
    /// Raw JSON was malformed.
    JsonSyntax(String),
    /// Required field missing or wrong JSON type.
    InvalidSchema {
        /// Field or path within the schema JSON.
        path: String,
        /// Explanation of the failure.
        message: String,
    },
}

impl fmt::Display for FormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonSyntax(msg) => write!(f, "form schema JSON syntax error: {msg}"),
            Self::InvalidSchema { path, message } => {
                write!(f, "invalid form schema at '{path}': {message}")
            }
        }
    }
}

impl std::error::Error for FormError {}

/// Typestate wrapper holding a form submission guaranteed to satisfy its [`FormSchema`].
///
/// Inner fields are private: a [`ParsedFormSubmission<Validated>`] can ONLY be constructed
/// through [`FormSchema::parse_submission_json`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedFormSubmission<S> {
    schema_id: FormSchemaId,
    values: BTreeMap<FieldKey, TypedFieldValue>,
    _state: PhantomData<S>,
}

impl ParsedFormSubmission<Validated> {
    /// Returns the [`FormSchemaId`] this submission was parsed against.
    pub fn schema_id(&self) -> &FormSchemaId {
        &self.schema_id
    }

    /// Returns the read-only map of parsed [`FieldKey`]s to [`TypedFieldValue`]s.
    pub fn values(&self) -> &BTreeMap<FieldKey, TypedFieldValue> {
        &self.values
    }

    /// Looks up a single validated field value by [`FieldKey`].
    pub fn get(&self, key: &FieldKey) -> Option<&TypedFieldValue> {
        self.values.get(key)
    }

    /// Serializes the validated values as a JSON object string.
    pub fn to_json_str(&self) -> String {
        self.to_json_value().to_compact_string()
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        let map = self
            .values
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_json_value()))
            .collect();
        JsonValue::Object(map)
    }
}

impl FormSchema {
    /// Constructs a trivial empty schema with no fields (useful for simple acknowledgements).
    pub fn empty(id: FormSchemaId, title: impl Into<String>) -> Self {
        Self {
            id,
            title: title.into(),
            description: String::new(),
            fields: Vec::new(),
        }
    }

    /// Parses and validates an untrusted JSON object string against this schema.
    ///
    /// Returns `Ok(ParsedFormSubmission<Validated>)` only when every field satisfies its
    /// [`FieldKind`] and `required` invariants; otherwise returns all collected
    /// [`FieldValidationError`]s so UIs can highlight every invalid field simultaneously.
    pub fn parse_submission_json(
        &self,
        raw_values_json: &str,
        now_unix_secs: u64,
    ) -> Result<ParsedFormSubmission<Validated>, Vec<FieldValidationError>> {
        let fallback_key = self
            .fields
            .first()
            .map_or_else(|| FieldKey::parse("form").expect("valid fallback key"), |f| f.key.clone());

        let parsed_json = if raw_values_json.trim().is_empty() {
            JsonValue::Object(BTreeMap::new())
        } else {
            JsonValue::parse(raw_values_json).map_err(|err| {
                vec![FieldValidationError {
                    field: fallback_key.clone(),
                    message: format!("invalid submission JSON: {err}"),
                }]
            })?
        };

        let Some(raw_map) = parsed_json.as_object() else {
            return Err(vec![FieldValidationError {
                field: fallback_key,
                message: "submission payload must be a JSON object".to_owned(),
            }]);
        };

        let mut values = BTreeMap::new();
        let mut errors = Vec::new();

        for field in &self.fields {
            if matches!(field.kind, FieldKind::ReadOnlyContext { .. }) {
                continue;
            }
            if let FieldKind::Conditional {
                when_field,
                when_equals,
                inner,
                ..
            } = &field.kind
            {
                let active = raw_map.get(when_field.as_str()).is_some_and(|v| match v {
                    JsonValue::Bool(b) => (if *b { "true" } else { "false" })
                        .eq_ignore_ascii_case(when_equals.trim()),
                    JsonValue::String(s) => s.trim().eq_ignore_ascii_case(when_equals.trim()),
                    JsonValue::Number(n) => n.to_string().eq_ignore_ascii_case(when_equals.trim()),
                    _ => false,
                });
                if !active {
                    continue;
                }
                let unwrapped = FormFieldSpec {
                    key: field.key.clone(),
                    label: field.label.clone(),
                    help_text: field.help_text.clone(),
                    kind: (**inner).clone(),
                    required: field.required,
                    binding: field.binding.clone(),
                };
                match parse_field_value(&unwrapped, raw_map.get(field.key.as_str()), now_unix_secs)
                {
                    Ok(Some(typed)) => {
                        values.insert(field.key.clone(), typed);
                    }
                    Ok(None) => {}
                    Err(message) => {
                        errors.push(FieldValidationError {
                            field: field.key.clone(),
                            message,
                        });
                    }
                }
                continue;
            }
            match parse_field_value(field, raw_map.get(field.key.as_str()), now_unix_secs) {
                Ok(Some(typed)) => {
                    values.insert(field.key.clone(), typed);
                }
                Ok(None) => {}
                Err(message) => {
                    errors.push(FieldValidationError {
                        field: field.key.clone(),
                        message,
                    });
                }
            }
        }

        if errors.is_empty() {
            Ok(ParsedFormSubmission {
                schema_id: self.id.clone(),
                values,
                _state: PhantomData,
            })
        } else {
            Err(errors)
        }
    }

    /// Projects each field's `binding.read_from` [`StatePath`] from `state_json` into a JSON
    /// object keyed by [`FieldKey`] for UI form hydration.
    pub fn hydrate_from_state_json(&self, state_json: &str) -> String {
        let state = JsonValue::parse(state_json).unwrap_or_else(|_| JsonValue::Object(BTreeMap::new()));
        let mut hydrated = BTreeMap::new();
        for field in &self.fields {
            if let Some(ref read_path) = field.binding.read_from {
                if let Some(val) = state.get_path(read_path) {
                    let projected = if matches!(field.kind, FieldKind::ReadOnlyContext { .. }) {
                        if let Some(lbl) = val
                            .as_object()
                            .and_then(|o| o.get("label"))
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.trim().is_empty())
                        {
                            JsonValue::String(lbl.to_owned())
                        } else {
                            val.clone()
                        }
                    } else {
                        val.clone()
                    };
                    hydrated.insert(field.key.as_str().to_owned(), projected);
                }
            }
        }
        JsonValue::Object(hydrated).to_compact_string()
    }

    /// Commits every field's `binding.write_to` [`StatePath`] from a validated submission
    /// into `state_json`, returning the updated JSON string.
    pub fn apply_submission_to_state_json(
        &self,
        state_json: &str,
        sub: &ParsedFormSubmission<Validated>,
    ) -> Result<String, String> {
        if sub.schema_id() != &self.id {
            return Err(format!(
                "submission schema '{}' does not match form schema '{}'",
                sub.schema_id(),
                self.id
            ));
        }

        let mut state = if state_json.trim().is_empty() {
            JsonValue::Object(BTreeMap::new())
        } else {
            JsonValue::parse(state_json).map_err(|err| format!("invalid workflow state JSON: {err}"))?
        };

        if state.as_object().is_none() {
            return Err("workflow state JSON must be a JSON object".to_owned());
        }

        for field in &self.fields {
            if let Some(ref write_path) = field.binding.write_to {
                if let Some(typed_val) = sub.get(&field.key) {
                    state.set_path(write_path, typed_val.to_json_value())?;
                }
            }
        }

        Ok(state.to_pretty_string())
    }

    /// Serializes this [`FormSchema`] into pretty JSON.
    pub fn to_json_str(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    /// Parses a [`FormSchema`] from a JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self, FormError> {
        let value = JsonValue::parse(raw).map_err(|e| FormError::JsonSyntax(e.to_string()))?;
        Self::from_json_value(&value)
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("id".to_owned(), JsonValue::String(self.id.as_str().to_owned()));
        obj.insert("title".to_owned(), JsonValue::String(self.title.clone()));
        obj.insert(
            "description".to_owned(),
            JsonValue::String(self.description.clone()),
        );
        obj.insert(
            "fields".to_owned(),
            JsonValue::Array(self.fields.iter().map(field_to_json).collect()),
        );
        JsonValue::Object(obj)
    }

    pub(crate) fn from_json_value(value: &JsonValue) -> Result<Self, FormError> {
        let map = value.as_object().ok_or_else(|| FormError::InvalidSchema {
            path: "$".to_owned(),
            message: "expected JSON object".to_owned(),
        })?;
        let id_str = req_str(map, "id", "id")?;
        let id = FormSchemaId::parse(id_str).map_err(|e| FormError::InvalidSchema {
            path: "id".to_owned(),
            message: e.to_string(),
        })?;
        let title = req_str(map, "title", "title")?.to_owned();
        let description = opt_str(map, "description", "description")?
            .unwrap_or("")
            .to_owned();
        let fields_arr = match map.get("fields") {
            None | Some(JsonValue::Null) => &[][..],
            Some(JsonValue::Array(items)) => items.as_slice(),
            Some(_) => {
                return Err(FormError::InvalidSchema {
                    path: "fields".to_owned(),
                    message: "expected array".to_owned(),
                });
            }
        };
        let fields = fields_arr
            .iter()
            .enumerate()
            .map(|(idx, item)| parse_field_spec(item, idx))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            id,
            title,
            description,
            fields,
        })
    }
}

fn parse_field_value(
    field: &FormFieldSpec,
    raw: Option<&JsonValue>,
    now_unix_secs: u64,
) -> Result<Option<TypedFieldValue>, String> {
    let Some(val) = raw.filter(|v| !matches!(v, JsonValue::Null)) else {
        if field.required {
            return Err(format!("'{}' is required", field.label));
        }
        return Ok(None);
    };

    match &field.kind {
        FieldKind::Text {
            min_len, max_len, ..
        } => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be a text string", field.label))?;
            if s.is_empty() && !field.required {
                return Ok(None);
            }
            if field.required && s.trim().is_empty() {
                return Err(format!("'{}' must not be blank", field.label));
            }
            let len = s.chars().count();
            if len < *min_len {
                return Err(format!(
                    "'{}' must be at least {min_len} characters (got {len})",
                    field.label
                ));
            }
            if *max_len > 0 && len > *max_len {
                return Err(format!(
                    "'{}' must be at most {max_len} characters (got {len})",
                    field.label
                ));
            }
            Ok(Some(TypedFieldValue::Text(s.to_owned())))
        }
        FieldKind::Integer { min, max, .. } => {
            let parsed = match val {
                JsonValue::Number(_) => val
                    .as_i64()
                    .ok_or_else(|| format!("'{}' must be a whole integer", field.label))?,
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() && !field.required {
                        return Ok(None);
                    }
                    trimmed
                        .parse::<i64>()
                        .map_err(|_| format!("'{}' must be a valid integer", field.label))?
                }
                _ => return Err(format!("'{}' must be an integer", field.label)),
            };
            if let Some(lo) = min {
                if parsed < *lo {
                    return Err(format!("'{}' must be >= {lo} (got {parsed})", field.label));
                }
            }
            if let Some(hi) = max {
                if parsed > *hi {
                    return Err(format!("'{}' must be <= {hi} (got {parsed})", field.label));
                }
            }
            Ok(Some(TypedFieldValue::Integer(parsed)))
        }
        FieldKind::Decimal {
            min, max, scale, ..
        } => {
            let parsed = match val {
                JsonValue::Number(n) if n.is_finite() => *n,
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() && !field.required {
                        return Ok(None);
                    }
                    let n = trimmed
                        .parse::<f64>()
                        .map_err(|_| format!("'{}' must be a valid decimal", field.label))?;
                    if !n.is_finite() {
                        return Err(format!("'{}' must be a finite decimal", field.label));
                    }
                    n
                }
                _ => return Err(format!("'{}' must be a decimal number", field.label)),
            };
            if let Some(lo) = min {
                if parsed < *lo {
                    return Err(format!("'{}' must be >= {lo} (got {parsed})", field.label));
                }
            }
            if let Some(hi) = max {
                if parsed > *hi {
                    return Err(format!("'{}' must be <= {hi} (got {parsed})", field.label));
                }
            }
            let factor = 10_f64.powi(i32::from(*scale));
            let scaled = parsed * factor;
            if (scaled - scaled.round()).abs() > 1e-6 {
                return Err(format!(
                    "'{}' exceeds maximum decimal scale of {scale} digits",
                    field.label
                ));
            }
            Ok(Some(TypedFieldValue::Decimal(parsed)))
        }
        FieldKind::Boolean { .. } => {
            let b = parse_bool_like(val, &field.label)?;
            Ok(Some(TypedFieldValue::Boolean(b)))
        }
        FieldKind::SingleSelect { options } => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be a string choice", field.label))?;
            if s.is_empty() && !field.required {
                return Ok(None);
            }
            if !options.iter().any(|opt| opt.value == s) {
                return Err(format!("'{}' has unsupported option '{s}'", field.label));
            }
            Ok(Some(TypedFieldValue::SingleChoice(s.to_owned())))
        }
        FieldKind::MultiSelect {
            options,
            min_items,
            max_items,
        } => {
            let arr = val
                .as_array()
                .ok_or_else(|| format!("'{}' must be an array of choices", field.label))?;
            let mut chosen = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("'{}' entries must be strings", field.label))?;
                if !options.iter().any(|opt| opt.value == s) {
                    return Err(format!("'{}' has unsupported option '{s}'", field.label));
                }
                if !chosen.iter().any(|existing: &String| existing == s) {
                    chosen.push(s.to_owned());
                }
            }
            let effective_min = if field.required && *min_items == 0 {
                1
            } else {
                *min_items
            };
            if chosen.len() < effective_min {
                return Err(format!(
                    "'{}' requires at least {effective_min} selection(s)",
                    field.label
                ));
            }
            if let Some(mx) = max_items {
                if chosen.len() > *mx {
                    return Err(format!(
                        "'{}' allows at most {mx} selection(s) (got {})",
                        field.label,
                        chosen.len()
                    ));
                }
            }
            Ok(Some(TypedFieldValue::MultiChoice(chosen)))
        }
        FieldKind::DateTime { must_be_future } => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be an ISO-8601 timestamp string", field.label))?;
            if s.is_empty() && !field.required {
                return Ok(None);
            }
            let unix = parse_iso8601_utc_unix(s).ok_or_else(|| {
                format!(
                    "'{}' must be a valid ISO-8601 UTC date/time (e.g. '2026-12-31T23:59:59Z')",
                    field.label
                )
            })?;
            if *must_be_future && unix <= now_unix_secs {
                return Err(format!("'{}' must be in the future", field.label));
            }
            Ok(Some(TypedFieldValue::DateTime(s.to_owned())))
        }
        FieldKind::Attestation { .. } => {
            let b = parse_bool_like(val, &field.label)?;
            if field.required && !b {
                return Err(format!(
                    "'{}' attestation must be explicitly accepted",
                    field.label
                ));
            }
            Ok(Some(TypedFieldValue::Attested(b)))
        }
        FieldKind::ReadOnlyContext { .. } => Ok(None),
        FieldKind::TaxonomyScope { constraint } => {
            parse_taxonomy_scope_json_value(val, field, constraint.clone())
        }
        FieldKind::CertificationPeriod {
            min_year, max_year, ..
        } => parse_certification_period_json_value(val, field, *min_year, *max_year),
        FieldKind::SlaScope { .. } => parse_sla_scope_json_value(val, field),
        FieldKind::EntityRef { allowed_kinds } => {
            parse_entity_ref_json_value(val, field, allowed_kinds)
        }
        FieldKind::SchemaTarget { allowed_kinds, .. } => {
            parse_schema_target_json_value(val, field, allowed_kinds)
        }
        FieldKind::Classification { allowed_tiers, .. } => {
            parse_classification_json_value(val, field, allowed_tiers)
        }
        FieldKind::BoundedMeasure {
            measure_kind,
            min,
            max,
            ..
        } => parse_bounded_measure_json_value(val, field, measure_kind.clone(), *min, *max),
        FieldKind::SlaTarget { .. } => {
            let raw = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be an SLA target string", field.label))?
                .trim();
            if raw.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            let parsed = dft::parse_sla_target(raw.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?;
            Ok(Some(TypedFieldValue::SlaTarget(parsed)))
        }
        FieldKind::SemVer { .. } => {
            let raw = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be a semantic version string", field.label))?
                .trim();
            if raw.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            let parsed = dft::parse_semver(raw.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?;
            Ok(Some(TypedFieldValue::SemVer(parsed)))
        }
        FieldKind::PartitionKey { .. } => {
            let raw = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be a partition/venue string", field.label))?
                .trim();
            if raw.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            let parsed = dft::parse_partition_key(raw.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?;
            Ok(Some(TypedFieldValue::PartitionKey(parsed)))
        }
        FieldKind::SliceRef => {
            let raw = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be a slice ID string", field.label))?
                .trim();
            if raw.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            let parsed = dft::parse_slice_ref(raw.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?;
            Ok(Some(TypedFieldValue::SliceRef(parsed)))
        }
        FieldKind::DelegationRef { .. } => {
            let raw = val
                .as_str()
                .ok_or_else(|| format!("'{}' must be an agent/delegation ID string", field.label))?
                .trim();
            if raw.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            let parsed = dft::parse_delegation_ref(raw.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?;
            Ok(Some(TypedFieldValue::DelegationRef(parsed)))
        }
        FieldKind::ActionScopes => {
            let raw = match val {
                JsonValue::String(s) => s.trim().to_owned(),
                JsonValue::Array(arr) => arr
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => {
                    return Err(format!(
                        "'{}' must be a scope summary string or array of Action::* names",
                        field.label
                    ));
                }
            };
            if raw.is_empty() {
                if field.required {
                    return Err(format!(
                        "'{}': select at least one Cedar Action scope",
                        field.label
                    ));
                }
                return Ok(None);
            }
            Ok(Some(TypedFieldValue::Text(raw)))
        }
        FieldKind::Conditional { inner, .. } => {
            let unwrapped = FormFieldSpec {
                key: field.key.clone(),
                label: field.label.clone(),
                help_text: field.help_text.clone(),
                kind: (**inner).clone(),
                required: field.required,
                binding: field.binding.clone(),
            };
            parse_field_value(&unwrapped, Some(val), now_unix_secs)
        }
    }
}

fn parse_entity_ref_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
    allowed_kinds: &[EntityRefKind],
) -> Result<Option<TypedFieldValue>, String> {
    let raw = match val {
        JsonValue::String(s) => s.trim().to_owned(),
        JsonValue::Object(obj) => {
            let id = obj
                .get("entity_id")
                .or_else(|| obj.get("id"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let kind = obj
                .get("entity_kind")
                .or_else(|| obj.get("kind"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if id.is_empty() {
                String::new()
            } else if kind.is_empty() {
                id.to_owned()
            } else {
                format!("{kind}:{id}")
            }
        }
        _ => {
            return Err(format!(
                "'{}' must be an entity identifier string or object",
                field.label
            ));
        }
    };
    if raw.is_empty() {
        if field.required {
            return Err(format!("'{}' is required", field.label));
        }
        return Ok(None);
    }
    let parsed = dft::parse_asset_ref(raw, allowed_kinds.to_vec())
        .map_err(|e| format!("'{}': {e}", field.label))?;
    Ok(Some(TypedFieldValue::EntityRef(parsed)))
}

fn parse_schema_target_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
    allowed_kinds: &[SchemaTargetKind],
) -> Result<Option<TypedFieldValue>, String> {
    let raw = match val {
        JsonValue::String(s) => s.trim().to_owned(),
        JsonValue::Object(obj) => obj
            .get("target_id")
            .or_else(|| obj.get("id"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim()
            .to_owned(),
        _ => {
            return Err(format!(
                "'{}' must be a column or metric identifier string",
                field.label
            ));
        }
    };
    if raw.is_empty() {
        if field.required {
            return Err(format!("'{}' is required", field.label));
        }
        return Ok(None);
    }
    let parsed = dft::parse_schema_target(raw, allowed_kinds.to_vec())
        .map_err(|e| format!("'{}': {e}", field.label))?;
    Ok(Some(TypedFieldValue::SchemaTarget(parsed)))
}

fn parse_classification_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
    allowed_tiers: &[FormDataClassification],
) -> Result<Option<TypedFieldValue>, String> {
    let raw = val
        .as_str()
        .ok_or_else(|| format!("'{}' must be a classification tier string", field.label))?
        .trim();
    if raw.is_empty() {
        if field.required {
            return Err(format!("'{}' is required", field.label));
        }
        return Ok(None);
    }
    let parsed = dft::parse_classification(raw.to_owned())
        .map_err(|e| format!("'{}': {e}", field.label))?;
    if !allowed_tiers.is_empty() {
        let p_str = dft::classification_to_str(parsed.clone());
        let ok = allowed_tiers
            .iter()
            .any(|t| dft::classification_to_str(t.clone()) == p_str);
        if !ok {
            return Err(format!(
                "'{}': classification tier '{p_str}' is not allowed",
                field.label
            ));
        }
    }
    Ok(Some(TypedFieldValue::Classification(parsed)))
}

fn parse_bounded_measure_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
    measure_kind: MeasureKind,
    min: u64,
    max: u64,
) -> Result<Option<TypedFieldValue>, String> {
    let raw_i64 = match val {
        JsonValue::Number(_) => val
            .as_i64()
            .ok_or_else(|| format!("'{}' must be a whole integer", field.label))?,
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            trimmed
                .parse::<i64>()
                .map_err(|_| format!("'{}' must be a valid whole number", field.label))?
        }
        _ => return Err(format!("'{}' must be a numeric value", field.label)),
    };
    let num_u64 = u64::try_from(raw_i64)
        .map_err(|_| format!("'{}' must be a non-negative integer", field.label))?;
    let parsed = dft::parse_bounded_measure(measure_kind, num_u64, min, max)
        .map_err(|e| format!("'{}': {e}", field.label))?;
    Ok(Some(TypedFieldValue::BoundedMeasure(parsed)))
}

fn parse_taxonomy_scope_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
    constraint: TaxonomySelectConstraint,
) -> Result<Option<TypedFieldValue>, String> {
    match val {
        JsonValue::Object(obj) => {
            let level = obj
                .get("level")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let domain_id = obj
                .get("domain_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let sub_domain_id = obj
                .get("sub_domain_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if domain_id.is_empty() && !field.required {
                return Ok(None);
            }
            let scope = dft::parse_taxonomy_scope(
                level.to_owned(),
                domain_id.to_owned(),
                sub_domain_id.to_owned(),
                constraint,
            )
            .map_err(|e| format!("'{}': {e}", field.label))?;
            let label = obj
                .get("label")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || {
                        let sub = dft::taxonomy_scope_sub_domain_id(scope.clone());
                        let dom = dft::taxonomy_scope_domain_id(scope.clone());
                        if sub.is_empty() {
                            dom
                        } else {
                            format!("{dom} / {sub}")
                        }
                    },
                    str::to_owned,
                );
            Ok(Some(TypedFieldValue::TaxonomyScope { scope, label }))
        }
        JsonValue::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            let scope = dft::parse_taxonomy_scope_wire(trimmed.to_owned(), constraint)
                .map_err(|e| format!("'{}': {e}", field.label))?;
            let label = {
                let sub = dft::taxonomy_scope_sub_domain_id(scope.clone());
                let dom = dft::taxonomy_scope_domain_id(scope.clone());
                if sub.is_empty() {
                    dom
                } else {
                    format!("{dom} / {sub}")
                }
            };
            Ok(Some(TypedFieldValue::TaxonomyScope { scope, label }))
        }
        _ => Err(format!(
            "'{}' must be a TaxonomyScope object or wire string",
            field.label
        )),
    }
}

fn parse_certification_period_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
    min_year: Option<u16>,
    max_year: Option<u16>,
) -> Result<Option<TypedFieldValue>, String> {
    let period = match val {
        JsonValue::Object(obj) => {
            let year_num = obj
                .get("year")
                .and_then(JsonValue::as_i64)
                .ok_or_else(|| format!("'{}' requires integer 'year'", field.label))?;
            let year_u16 = u16::try_from(year_num).map_err(|_| {
                format!("'{}': calendar year must be between 1000 and 9999", field.label)
            })?;
            let cal_year = dft::parse_calendar_year(year_u16)
                .map_err(|e| format!("'{}': {e}", field.label))?;
            let q_str = obj
                .get("quarter")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("'{}' requires 'quarter' (Q1..Q4)", field.label))?;
            let quarter = dft::parse_quarter(q_str.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?;
            dft::make_period(cal_year, quarter)
        }
        JsonValue::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                if field.required {
                    return Err(format!("'{}' is required", field.label));
                }
                return Ok(None);
            }
            dft::parse_period_str(trimmed.to_owned())
                .map_err(|e| format!("'{}': {e}", field.label))?
        }
        _ => {
            return Err(format!(
                "'{}' must be a CertificationPeriod object or YYYY-Q# string",
                field.label
            ));
        }
    };
    let y_val = dft::calendar_year_value(dft::period_year(period.clone()));
    if let Some(lo) = min_year
        && y_val < lo
    {
        return Err(format!(
            "'{}': year must be >= {lo} (got {y_val})",
            field.label
        ));
    }
    if let Some(hi) = max_year
        && y_val > hi
    {
        return Err(format!(
            "'{}': year must be <= {hi} (got {y_val})",
            field.label
        ));
    }
    Ok(Some(TypedFieldValue::CertificationPeriod(period)))
}

fn parse_sla_scope_json_value(
    val: &JsonValue,
    field: &FormFieldSpec,
) -> Result<Option<TypedFieldValue>, String> {
    let wire = match val {
        JsonValue::Object(obj) => {
            let targets = obj
                .get("targets")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| format!("'{}' must include a 'targets' array", field.label))?;
            if targets.is_empty() {
                if field.required {
                    return Err(format!(
                        "'{}': select at least one dataset or data product",
                        field.label
                    ));
                }
                return Ok(None);
            }
            let mut encoded_items = Vec::with_capacity(targets.len());
            for item in targets {
                let Some(map) = item.as_object() else {
                    return Err(format!("'{}': invalid target entry", field.label));
                };
                let kind = map
                    .get("asset_kind")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("dataset")
                    .trim();
                let asset_id = map
                    .get("asset_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim();
                let dims: Vec<&str> = map
                    .get("sla_dimensions")
                    .or_else(|| map.get("slas"))
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                encoded_items.push(format!("{kind}|{asset_id}|{}", dims.join("+")));
            }
            let notes = obj
                .get("additional_notes")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            if notes.is_empty() {
                encoded_items.join(";")
            } else {
                format!("{}||{notes}", encoded_items.join(";"))
            }
        }
        JsonValue::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                if field.required {
                    return Err(format!(
                        "'{}': select at least one dataset or data product",
                        field.label
                    ));
                }
                return Ok(None);
            }
            trimmed.to_owned()
        }
        _ => {
            return Err(format!(
                "'{}' must be an SlaScope object or wire string",
                field.label
            ));
        }
    };
    let parsed = dft::parse_certification_scope_wire(wire)
        .map_err(|e| format!("'{}': {e}", field.label))?;
    Ok(Some(TypedFieldValue::SlaScope(parsed)))
}

fn parse_bool_like(val: &JsonValue, label: &str) -> Result<bool, String> {
    match val {
        JsonValue::Bool(b) => Ok(*b),
        JsonValue::String(s) if s == "true" => Ok(true),
        JsonValue::String(s) if s == "false" => Ok(false),
        _ => Err(format!("'{label}' must be a boolean")),
    }
}

/// Pure-stdlib ISO-8601 UTC timestamp parser supporting:
/// - `YYYY-MM-DD` (interpreted as `00:00:00Z`)
/// - `YYYY-MM-DDTHH:MMZ`
/// - `YYYY-MM-DDTHH:MM:SSZ`
fn parse_iso8601_utc_unix(s: &str) -> Option<u64> {
    let (date_part, time_part) = match s.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if d_parts.next().is_some() || !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }

    let (hour, minute, second) = if let Some(tp) = time_part {
        let stripped = tp.strip_suffix('Z')?;
        let mut t_parts = stripped.split(':');
        let h: u32 = t_parts.next()?.parse().ok()?;
        let m: u32 = t_parts.next()?.parse().ok()?;
        let sec: u32 = match t_parts.next() {
            Some(sec_str) => {
                // Ignore optional fractional seconds like `.123`
                let whole = sec_str.split('.').next()?;
                whole.parse().ok()?
            }
            None => 0,
        };
        if t_parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
            return None;
        }
        (h, m, sec)
    } else {
        (0, 0, 0)
    };

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = u64::try_from(days).ok()? * crate::constants::SECS_PER_DAY
        + u64::from(hour) * crate::constants::SECS_PER_HOUR
        + u64::from(minute) * crate::constants::SECS_PER_MINUTE
        + u64::from(second);
    Some(secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since `1970-01-01`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[allow(clippy::cast_precision_loss)]
fn field_to_json(f: &FormFieldSpec) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("key".to_owned(), JsonValue::String(f.key.as_str().to_owned()));
    obj.insert("label".to_owned(), JsonValue::String(f.label.clone()));
    obj.insert("help_text".to_owned(), JsonValue::String(f.help_text.clone()));
    if let FieldKind::Conditional {
        when_field,
        when_equals,
        branch_label,
        inner,
    } = &f.kind
    {
        obj.insert("kind".to_owned(), kind_to_json(inner));
        let mut vw = BTreeMap::new();
        vw.insert(
            "field".to_owned(),
            JsonValue::String(when_field.as_str().to_owned()),
        );
        vw.insert("equals".to_owned(), JsonValue::String(when_equals.clone()));
        if !branch_label.is_empty() {
            vw.insert(
                "branch_label".to_owned(),
                JsonValue::String(branch_label.clone()),
            );
        }
        obj.insert("visible_when".to_owned(), JsonValue::Object(vw));
    } else {
        obj.insert("kind".to_owned(), kind_to_json(&f.kind));
    }
    obj.insert("required".to_owned(), JsonValue::Bool(f.required));
    obj.insert("binding".to_owned(), binding_to_json(&f.binding));
    JsonValue::Object(obj)
}

#[allow(clippy::cast_precision_loss)]
fn kind_to_json(kind: &FieldKind) -> JsonValue {
    let mut obj = BTreeMap::new();
    match kind {
        FieldKind::Text {
            min_len,
            max_len,
            multiline,
        } => {
            obj.insert("type".to_owned(), JsonValue::String("text".to_owned()));
            obj.insert("min_len".to_owned(), JsonValue::Number(*min_len as f64));
            obj.insert("max_len".to_owned(), JsonValue::Number(*max_len as f64));
            obj.insert("multiline".to_owned(), JsonValue::Bool(*multiline));
        }
        FieldKind::Integer { min, max, unit } => {
            obj.insert("type".to_owned(), JsonValue::String("integer".to_owned()));
            if let Some(lo) = min {
                obj.insert("min".to_owned(), JsonValue::Number(*lo as f64));
            }
            if let Some(hi) = max {
                obj.insert("max".to_owned(), JsonValue::Number(*hi as f64));
            }
            if let Some(u) = unit {
                obj.insert("unit".to_owned(), JsonValue::String(u.clone()));
            }
        }
        FieldKind::Decimal {
            min,
            max,
            scale,
            unit,
        } => {
            obj.insert("type".to_owned(), JsonValue::String("decimal".to_owned()));
            if let Some(lo) = min {
                obj.insert("min".to_owned(), JsonValue::Number(*lo));
            }
            if let Some(hi) = max {
                obj.insert("max".to_owned(), JsonValue::Number(*hi));
            }
            obj.insert("scale".to_owned(), JsonValue::Number(f64::from(*scale)));
            if let Some(u) = unit {
                obj.insert("unit".to_owned(), JsonValue::String(u.clone()));
            }
        }
        FieldKind::Boolean {
            true_label,
            false_label,
        } => {
            obj.insert("type".to_owned(), JsonValue::String("boolean".to_owned()));
            obj.insert(
                "true_label".to_owned(),
                JsonValue::String(true_label.clone()),
            );
            obj.insert(
                "false_label".to_owned(),
                JsonValue::String(false_label.clone()),
            );
        }
        FieldKind::SingleSelect { options } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("single_select".to_owned()),
            );
            obj.insert("options".to_owned(), options_to_json(options));
        }
        FieldKind::MultiSelect {
            options,
            min_items,
            max_items,
        } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("multi_select".to_owned()),
            );
            obj.insert("options".to_owned(), options_to_json(options));
            obj.insert("min_items".to_owned(), JsonValue::Number(*min_items as f64));
            if let Some(mx) = max_items {
                obj.insert("max_items".to_owned(), JsonValue::Number(*mx as f64));
            }
        }
        FieldKind::DateTime { must_be_future } => {
            obj.insert("type".to_owned(), JsonValue::String("date_time".to_owned()));
            obj.insert(
                "must_be_future".to_owned(),
                JsonValue::Bool(*must_be_future),
            );
        }
        FieldKind::Attestation { statement } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("attestation".to_owned()),
            );
            obj.insert("statement".to_owned(), JsonValue::String(statement.clone()));
        }
        FieldKind::ReadOnlyContext { format } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("read_only_context".to_owned()),
            );
            obj.insert("format".to_owned(), JsonValue::String(format.clone()));
        }
        FieldKind::TaxonomyScope { constraint } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("taxonomy_scope".to_owned()),
            );
            obj.insert(
                "constraint".to_owned(),
                JsonValue::String(dft::taxonomy_constraint_to_str(constraint.clone())),
            );
        }
        FieldKind::CertificationPeriod {
            min_year,
            max_year,
            default_current,
        } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("certification_period".to_owned()),
            );
            if let Some(lo) = min_year {
                obj.insert("min_year".to_owned(), JsonValue::Number(f64::from(*lo)));
            }
            if let Some(hi) = max_year {
                obj.insert("max_year".to_owned(), JsonValue::Number(f64::from(*hi)));
            }
            obj.insert(
                "default_current".to_owned(),
                JsonValue::Bool(*default_current),
            );
        }
        FieldKind::SlaScope {
            source_scope_field,
            allow_notes,
        } => {
            obj.insert("type".to_owned(), JsonValue::String("sla_scope".to_owned()));
            if let Some(src) = source_scope_field {
                obj.insert(
                    "source_scope_field".to_owned(),
                    JsonValue::String(src.as_str().to_owned()),
                );
            }
            obj.insert("allow_notes".to_owned(), JsonValue::Bool(*allow_notes));
        }
        FieldKind::EntityRef { allowed_kinds } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("entity_ref".to_owned()),
            );
            obj.insert(
                "allowed_kinds".to_owned(),
                JsonValue::Array(
                    allowed_kinds
                        .iter()
                        .map(|k| JsonValue::String(dft::entity_ref_kind_to_str(k.clone())))
                        .collect(),
                ),
            );
        }
        FieldKind::SchemaTarget {
            parent_entity_field,
            allowed_kinds,
            allow_custom,
        } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("schema_target".to_owned()),
            );
            if let Some(parent) = parent_entity_field {
                obj.insert(
                    "parent_entity_field".to_owned(),
                    JsonValue::String(parent.as_str().to_owned()),
                );
            }
            obj.insert(
                "allowed_kinds".to_owned(),
                JsonValue::Array(
                    allowed_kinds
                        .iter()
                        .map(|k| JsonValue::String(dft::schema_target_kind_to_str(k.clone())))
                        .collect(),
                ),
            );
            obj.insert("allow_custom".to_owned(), JsonValue::Bool(*allow_custom));
        }
        FieldKind::Classification {
            allowed_tiers,
            show_sod_impact,
        } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("classification".to_owned()),
            );
            obj.insert(
                "allowed_tiers".to_owned(),
                JsonValue::Array(
                    allowed_tiers
                        .iter()
                        .map(|t| JsonValue::String(dft::classification_to_str(t.clone())))
                        .collect(),
                ),
            );
            obj.insert(
                "show_sod_impact".to_owned(),
                JsonValue::Bool(*show_sod_impact),
            );
        }
        FieldKind::BoundedMeasure {
            measure_kind,
            min,
            max,
            presets,
        } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("bounded_measure".to_owned()),
            );
            obj.insert(
                "measure_kind".to_owned(),
                JsonValue::String(dft::measure_kind_to_str(measure_kind.clone())),
            );
            obj.insert("min".to_owned(), JsonValue::Number(*min as f64));
            obj.insert("max".to_owned(), JsonValue::Number(*max as f64));
            obj.insert(
                "presets".to_owned(),
                JsonValue::Array(presets.iter().map(|v| JsonValue::Number(*v as f64)).collect()),
            );
        }
        FieldKind::SlaTarget {
            parent_entity_field,
            property_field,
            compare_against_field,
            sync_weakened_field,
        } => {
            obj.insert("type".to_owned(), JsonValue::String("sla_target".to_owned()));
            if let Some(p) = parent_entity_field {
                obj.insert(
                    "parent_entity_field".to_owned(),
                    JsonValue::String(p.as_str().to_owned()),
                );
            }
            if let Some(p) = property_field {
                obj.insert(
                    "property_field".to_owned(),
                    JsonValue::String(p.as_str().to_owned()),
                );
            }
            if let Some(c) = compare_against_field {
                obj.insert(
                    "compare_against_field".to_owned(),
                    JsonValue::String(c.as_str().to_owned()),
                );
            }
            if let Some(s) = sync_weakened_field {
                obj.insert(
                    "sync_weakened_field".to_owned(),
                    JsonValue::String(s.as_str().to_owned()),
                );
            }
        }
        FieldKind::SemVer { allow_prerelease } => {
            obj.insert("type".to_owned(), JsonValue::String("semver".to_owned()));
            obj.insert(
                "allow_prerelease".to_owned(),
                JsonValue::Bool(*allow_prerelease),
            );
        }
        FieldKind::PartitionKey {
            parent_dataset_field,
        } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("partition_key".to_owned()),
            );
            if let Some(p) = parent_dataset_field {
                obj.insert(
                    "parent_dataset_field".to_owned(),
                    JsonValue::String(p.as_str().to_owned()),
                );
            }
        }
        FieldKind::SliceRef => {
            obj.insert("type".to_owned(), JsonValue::String("slice_ref".to_owned()));
        }
        FieldKind::DelegationRef { role, linked_field } => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("delegation_ref".to_owned()),
            );
            obj.insert("role".to_owned(), JsonValue::String(role.clone()));
            if let Some(lf) = linked_field {
                obj.insert(
                    "linked_field".to_owned(),
                    JsonValue::String(lf.as_str().to_owned()),
                );
            }
        }
        FieldKind::ActionScopes => {
            obj.insert(
                "type".to_owned(),
                JsonValue::String("action_scopes".to_owned()),
            );
        }
        FieldKind::Conditional { inner, .. } => {
            return kind_to_json(inner);
        }
    }
    JsonValue::Object(obj)
}

fn options_to_json(options: &[SelectOption]) -> JsonValue {
    JsonValue::Array(
        options
            .iter()
            .map(|opt| {
                let mut m = BTreeMap::new();
                m.insert("value".to_owned(), JsonValue::String(opt.value.clone()));
                m.insert("label".to_owned(), JsonValue::String(opt.label.clone()));
                JsonValue::Object(m)
            })
            .collect(),
    )
}

fn binding_to_json(binding: &StateBinding) -> JsonValue {
    let mut obj = BTreeMap::new();
    if let Some(ref rf) = binding.read_from {
        obj.insert(
            "read_from".to_owned(),
            JsonValue::String(rf.as_str().to_owned()),
        );
    }
    if let Some(ref wt) = binding.write_to {
        obj.insert(
            "write_to".to_owned(),
            JsonValue::String(wt.as_str().to_owned()),
        );
    }
    JsonValue::Object(obj)
}

fn parse_field_spec(val: &JsonValue, idx: usize) -> Result<FormFieldSpec, FormError> {
    let prefix = format!("fields[{idx}]");
    let map = val.as_object().ok_or_else(|| FormError::InvalidSchema {
        path: prefix.clone(),
        message: "expected JSON object".to_owned(),
    })?;
    let key_str = req_str(map, "key", &format!("{prefix}.key"))?;
    let key = FieldKey::parse(key_str).map_err(|e| FormError::InvalidSchema {
        path: format!("{prefix}.key"),
        message: e.to_string(),
    })?;
    let label = req_str(map, "label", &format!("{prefix}.label"))?.to_owned();
    let help_text = opt_str(map, "help_text", &format!("{prefix}.help_text"))?
        .unwrap_or("")
        .to_owned();
    let required = opt_bool(map, "required", false, &format!("{prefix}.required"))?;
    let kind_val = map.get("kind").ok_or_else(|| FormError::InvalidSchema {
        path: format!("{prefix}.kind"),
        message: "missing required 'kind' object".to_owned(),
    })?;
    let base_kind = parse_field_kind(kind_val, &format!("{prefix}.kind"))?;
    let kind = match map.get("visible_when") {
        None | Some(JsonValue::Null) => base_kind,
        Some(vw_val) => {
            let vw_map = vw_val.as_object().ok_or_else(|| FormError::InvalidSchema {
                path: format!("{prefix}.visible_when"),
                message: "expected JSON object".to_owned(),
            })?;
            let wf_str = req_str(vw_map, "field", &format!("{prefix}.visible_when.field"))?;
            let when_field = FieldKey::parse(wf_str).map_err(|e| FormError::InvalidSchema {
                path: format!("{prefix}.visible_when.field"),
                message: e.to_string(),
            })?;
            let when_equals = opt_str(vw_map, "equals", &format!("{prefix}.visible_when.equals"))?
                .unwrap_or("true")
                .to_owned();
            let branch_label = opt_str(
                vw_map,
                "branch_label",
                &format!("{prefix}.visible_when.branch_label"),
            )?
            .unwrap_or("")
            .to_owned();
            FieldKind::Conditional {
                when_field,
                when_equals,
                branch_label,
                inner: Box::new(base_kind),
            }
        }
    };
    let binding = match map.get("binding") {
        None | Some(JsonValue::Null) => StateBinding::default(),
        Some(bv) => parse_state_binding(bv, &format!("{prefix}.binding"))?,
    };
    Ok(FormFieldSpec {
        key,
        label,
        help_text,
        kind,
        required,
        binding,
    })
}

fn parse_field_kind(val: &JsonValue, path: &str) -> Result<FieldKind, FormError> {
    let map = val.as_object().ok_or_else(|| FormError::InvalidSchema {
        path: path.to_owned(),
        message: "expected JSON object".to_owned(),
    })?;
    let kind_type = req_str(map, "type", &format!("{path}.type"))?;
    match kind_type {
        "text" => Ok(FieldKind::Text {
            min_len: opt_usize(map, "min_len", 0, &format!("{path}.min_len"))?,
            max_len: opt_usize(map, "max_len", 0, &format!("{path}.max_len"))?,
            multiline: opt_bool(map, "multiline", false, &format!("{path}.multiline"))?,
        }),
        "integer" => Ok(FieldKind::Integer {
            min: opt_i64(map, "min", &format!("{path}.min"))?,
            max: opt_i64(map, "max", &format!("{path}.max"))?,
            unit: opt_str(map, "unit", &format!("{path}.unit"))?.map(str::to_owned),
        }),
        "decimal" => {
            let scale_u64 = opt_usize(map, "scale", 2, &format!("{path}.scale"))?;
            let scale = u8::try_from(scale_u64).map_err(|_| FormError::InvalidSchema {
                path: format!("{path}.scale"),
                message: "scale must fit in u8".to_owned(),
            })?;
            Ok(FieldKind::Decimal {
                min: opt_f64(map, "min", &format!("{path}.min"))?,
                max: opt_f64(map, "max", &format!("{path}.max"))?,
                scale,
                unit: opt_str(map, "unit", &format!("{path}.unit"))?.map(str::to_owned),
            })
        }
        "boolean" => Ok(FieldKind::Boolean {
            true_label: opt_str(map, "true_label", &format!("{path}.true_label"))?
                .unwrap_or("Yes")
                .to_owned(),
            false_label: opt_str(map, "false_label", &format!("{path}.false_label"))?
                .unwrap_or("No")
                .to_owned(),
        }),
        "single_select" => Ok(FieldKind::SingleSelect {
            options: parse_select_options(map, &format!("{path}.options"))?,
        }),
        "multi_select" => Ok(FieldKind::MultiSelect {
            options: parse_select_options(map, &format!("{path}.options"))?,
            min_items: opt_usize(map, "min_items", 0, &format!("{path}.min_items"))?,
            max_items: opt_usize_opt(map, "max_items", &format!("{path}.max_items"))?,
        }),
        "date_time" => Ok(FieldKind::DateTime {
            must_be_future: opt_bool(
                map,
                "must_be_future",
                false,
                &format!("{path}.must_be_future"),
            )?,
        }),
        "attestation" => Ok(FieldKind::Attestation {
            statement: req_str(map, "statement", &format!("{path}.statement"))?.to_owned(),
        }),
        "read_only_context" => Ok(FieldKind::ReadOnlyContext {
            format: opt_str(map, "format", &format!("{path}.format"))?
                .unwrap_or("text")
                .to_owned(),
        }),
        "taxonomy_scope" => {
            let constraint_raw = opt_str(map, "constraint", &format!("{path}.constraint"))?
                .unwrap_or("domain_or_sub_domain");
            Ok(FieldKind::TaxonomyScope {
                constraint: dft::parse_taxonomy_constraint(constraint_raw.to_owned()),
            })
        }
        "certification_period" => {
            let min_year = opt_i64(map, "min_year", &format!("{path}.min_year"))?
                .map(|v| {
                    u16::try_from(v).map_err(|_| FormError::InvalidSchema {
                        path: format!("{path}.min_year"),
                        message: "min_year must fit in u16 (1000..=9999)".to_owned(),
                    })
                })
                .transpose()?;
            let max_year = opt_i64(map, "max_year", &format!("{path}.max_year"))?
                .map(|v| {
                    u16::try_from(v).map_err(|_| FormError::InvalidSchema {
                        path: format!("{path}.max_year"),
                        message: "max_year must fit in u16 (1000..=9999)".to_owned(),
                    })
                })
                .transpose()?;
            let default_current = opt_bool(
                map,
                "default_current",
                true,
                &format!("{path}.default_current"),
            )?;
            Ok(FieldKind::CertificationPeriod {
                min_year,
                max_year,
                default_current,
            })
        }
        "sla_scope" => {
            let source_scope_field = opt_str(
                map,
                "source_scope_field",
                &format!("{path}.source_scope_field"),
            )?
            .map(|raw| {
                FieldKey::parse(raw).map_err(|e| FormError::InvalidSchema {
                    path: format!("{path}.source_scope_field"),
                    message: e.to_string(),
                })
            })
            .transpose()?;
            let allow_notes =
                opt_bool(map, "allow_notes", true, &format!("{path}.allow_notes"))?;
            Ok(FieldKind::SlaScope {
                source_scope_field,
                allow_notes,
            })
        }
        "entity_ref" => {
            let allowed_kinds = map
                .get("allowed_kinds")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(i, item)| {
                            let s = item.as_str().ok_or_else(|| FormError::InvalidSchema {
                                path: format!("{path}.allowed_kinds[{i}]"),
                                message: "expected string".to_owned(),
                            })?;
                            dft::parse_entity_ref_kind(s.to_owned()).map_err(|e| {
                                FormError::InvalidSchema {
                                    path: format!("{path}.allowed_kinds[{i}]"),
                                    message: e,
                                }
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            Ok(FieldKind::EntityRef { allowed_kinds })
        }
        "schema_target" => {
            let parent_entity_field = opt_str(
                map,
                "parent_entity_field",
                &format!("{path}.parent_entity_field"),
            )?
            .map(|raw| {
                FieldKey::parse(raw).map_err(|e| FormError::InvalidSchema {
                    path: format!("{path}.parent_entity_field"),
                    message: e.to_string(),
                })
            })
            .transpose()?;
            let allowed_kinds = map
                .get("allowed_kinds")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(i, item)| {
                            let s = item.as_str().ok_or_else(|| FormError::InvalidSchema {
                                path: format!("{path}.allowed_kinds[{i}]"),
                                message: "expected string".to_owned(),
                            })?;
                            dft::parse_schema_target_kind(s.to_owned()).map_err(|e| {
                                FormError::InvalidSchema {
                                    path: format!("{path}.allowed_kinds[{i}]"),
                                    message: e,
                                }
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            let allow_custom =
                opt_bool(map, "allow_custom", true, &format!("{path}.allow_custom"))?;
            Ok(FieldKind::SchemaTarget {
                parent_entity_field,
                allowed_kinds,
                allow_custom,
            })
        }
        "classification" => {
            let allowed_tiers = map
                .get("allowed_tiers")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(i, item)| {
                            let s = item.as_str().ok_or_else(|| FormError::InvalidSchema {
                                path: format!("{path}.allowed_tiers[{i}]"),
                                message: "expected string".to_owned(),
                            })?;
                            dft::parse_classification(s.to_owned()).map_err(|e| {
                                FormError::InvalidSchema {
                                    path: format!("{path}.allowed_tiers[{i}]"),
                                    message: e,
                                }
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            let show_sod_impact = opt_bool(
                map,
                "show_sod_impact",
                true,
                &format!("{path}.show_sod_impact"),
            )?;
            Ok(FieldKind::Classification {
                allowed_tiers,
                show_sod_impact,
            })
        }
        "bounded_measure" => {
            let kind_str = opt_str(map, "measure_kind", &format!("{path}.measure_kind"))?
                .unwrap_or("percentage");
            let measure_kind = dft::parse_measure_kind(kind_str.to_owned());
            let min = opt_usize(map, "min", 0, &format!("{path}.min"))? as u64;
            let max = opt_usize(map, "max", 0, &format!("{path}.max"))? as u64;
            let presets = map
                .get("presets")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_i64)
                        .filter_map(|v| u64::try_from(v).ok())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(FieldKind::BoundedMeasure {
                measure_kind,
                min,
                max,
                presets,
            })
        }
        "sla_target" => {
            let parse_opt_key = |name: &str| -> Result<Option<FieldKey>, FormError> {
                opt_str(map, name, &format!("{path}.{name}"))?
                    .map(|raw| {
                        FieldKey::parse(raw).map_err(|e| FormError::InvalidSchema {
                            path: format!("{path}.{name}"),
                            message: e.to_string(),
                        })
                    })
                    .transpose()
            };
            Ok(FieldKind::SlaTarget {
                parent_entity_field: parse_opt_key("parent_entity_field")?,
                property_field: parse_opt_key("property_field")?,
                compare_against_field: parse_opt_key("compare_against_field")?,
                sync_weakened_field: parse_opt_key("sync_weakened_field")?,
            })
        }
        "semver" => {
            let allow_prerelease = opt_bool(
                map,
                "allow_prerelease",
                true,
                &format!("{path}.allow_prerelease"),
            )?;
            Ok(FieldKind::SemVer { allow_prerelease })
        }
        "partition_key" => {
            let parent_dataset_field = opt_str(
                map,
                "parent_dataset_field",
                &format!("{path}.parent_dataset_field"),
            )?
            .map(|raw| {
                FieldKey::parse(raw).map_err(|e| FormError::InvalidSchema {
                    path: format!("{path}.parent_dataset_field"),
                    message: e.to_string(),
                })
            })
            .transpose()?;
            Ok(FieldKind::PartitionKey {
                parent_dataset_field,
            })
        }
        "slice_ref" => Ok(FieldKind::SliceRef),
        "delegation_ref" => {
            let role = opt_str(map, "role", &format!("{path}.role"))?
                .unwrap_or("agent_id")
                .to_owned();
            let linked_field = opt_str(map, "linked_field", &format!("{path}.linked_field"))?
                .map(|raw| {
                    FieldKey::parse(raw).map_err(|e| FormError::InvalidSchema {
                        path: format!("{path}.linked_field"),
                        message: e.to_string(),
                    })
                })
                .transpose()?;
            Ok(FieldKind::DelegationRef { role, linked_field })
        }
        "action_scopes" => Ok(FieldKind::ActionScopes),
        other => Err(FormError::InvalidSchema {
            path: format!("{path}.type"),
            message: format!("unknown field kind '{other}'"),
        }),
    }
}

fn parse_select_options(
    map: &BTreeMap<String, JsonValue>,
    path: &str,
) -> Result<Vec<SelectOption>, FormError> {
    let arr = map
        .get("options")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| FormError::InvalidSchema {
            path: path.to_owned(),
            message: "expected 'options' array".to_owned(),
        })?;
    arr.iter()
        .enumerate()
        .map(|(idx, item)| {
            let opt_map = item.as_object().ok_or_else(|| FormError::InvalidSchema {
                path: format!("{path}[{idx}]"),
                message: "expected option object".to_owned(),
            })?;
            let value = req_str(opt_map, "value", &format!("{path}[{idx}].value"))?.to_owned();
            let label = req_str(opt_map, "label", &format!("{path}[{idx}].label"))?.to_owned();
            Ok(SelectOption { value, label })
        })
        .collect()
}

fn parse_state_binding(val: &JsonValue, path: &str) -> Result<StateBinding, FormError> {
    let map = val.as_object().ok_or_else(|| FormError::InvalidSchema {
        path: path.to_owned(),
        message: "expected binding object".to_owned(),
    })?;
    let read_from = match opt_str(map, "read_from", &format!("{path}.read_from"))? {
        Some(s) => Some(StatePath::parse(s).map_err(|e| FormError::InvalidSchema {
            path: format!("{path}.read_from"),
            message: e.to_string(),
        })?),
        None => None,
    };
    let write_to = match opt_str(map, "write_to", &format!("{path}.write_to"))? {
        Some(s) => Some(StatePath::parse(s).map_err(|e| FormError::InvalidSchema {
            path: format!("{path}.write_to"),
            message: e.to_string(),
        })?),
        None => None,
    };
    Ok(StateBinding {
        read_from,
        write_to,
    })
}

fn req_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a str, FormError> {
    map.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| FormError::InvalidSchema {
            path: path.to_owned(),
            message: format!("missing required string field '{key}'"),
        })
}

fn opt_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, FormError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(FormError::InvalidSchema {
            path: path.to_owned(),
            message: format!("expected string for '{key}'"),
        }),
    }
}

fn opt_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    default: bool,
    path: &str,
) -> Result<bool, FormError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(FormError::InvalidSchema {
            path: path.to_owned(),
            message: format!("expected boolean for '{key}'"),
        }),
    }
}

fn opt_i64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<i64>, FormError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| FormError::InvalidSchema {
            path: path.to_owned(),
            message: format!("expected integer for '{key}'"),
        }),
    }
}

fn opt_f64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<f64>, FormError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(n)) if n.is_finite() => Ok(Some(*n)),
        Some(_) => Err(FormError::InvalidSchema {
            path: path.to_owned(),
            message: format!("expected number for '{key}'"),
        }),
    }
}

fn opt_usize_opt(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<usize>, FormError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let u = v.as_u64().ok_or_else(|| FormError::InvalidSchema {
                path: path.to_owned(),
                message: format!("expected non-negative integer for '{key}'"),
            })?;
            usize::try_from(u)
                .map(Some)
                .map_err(|_| FormError::InvalidSchema {
                    path: path.to_owned(),
                    message: format!("integer overflow for '{key}'"),
                })
        }
    }
}

fn opt_usize(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    default: usize,
    path: &str,
) -> Result<usize, FormError> {
    Ok(opt_usize_opt(map, key, path)?.unwrap_or(default))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_comprehensive_schema() -> FormSchema {
        FormSchema {
            id: FormSchemaId::parse("dataset_access_review").unwrap(),
            title: "Dataset Access Review".to_owned(),
            description: "Review and attest to dataset access request.".to_owned(),
            fields: vec![
                FormFieldSpec {
                    key: FieldKey::parse("dataset_summary").unwrap(),
                    label: "Dataset".to_owned(),
                    help_text: "Requested dataset context".to_owned(),
                    kind: FieldKind::ReadOnlyContext {
                        format: "badge".to_owned(),
                    },
                    required: false,
                    binding: StateBinding {
                        read_from: Some(StatePath::parse("request.dataset_id").unwrap()),
                        write_to: None,
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("rationale").unwrap(),
                    label: "Rationale".to_owned(),
                    help_text: "Explain business justification".to_owned(),
                    kind: FieldKind::Text {
                        min_len: 5,
                        max_len: 100,
                        multiline: true,
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: Some(StatePath::parse("review.rationale").unwrap()),
                        write_to: Some(StatePath::parse("review.rationale").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("duration_days").unwrap(),
                    label: "Duration".to_owned(),
                    help_text: "Access TTL in days".to_owned(),
                    kind: FieldKind::Integer {
                        min: Some(1),
                        max: Some(90),
                        unit: Some("days".to_owned()),
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: Some(StatePath::parse("request.duration_days").unwrap()),
                        write_to: Some(StatePath::parse("grant.duration_days").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("fee_bps").unwrap(),
                    label: "Fee Threshold".to_owned(),
                    help_text: "Max fee impact in bps".to_owned(),
                    kind: FieldKind::Decimal {
                        min: Some(0.0),
                        max: Some(50.0),
                        scale: 2,
                        unit: Some("bps".to_owned()),
                    },
                    required: false,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(StatePath::parse("grant.fee_bps").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("pii_masked").unwrap(),
                    label: "Mask PII".to_owned(),
                    help_text: "Apply CLS redaction".to_owned(),
                    kind: FieldKind::Boolean {
                        true_label: "Enforced".to_owned(),
                        false_label: "Unmasked".to_owned(),
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(StatePath::parse("grant.pii_masked").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("tier").unwrap(),
                    label: "Sensitivity Tier".to_owned(),
                    help_text: String::new(),
                    kind: FieldKind::SingleSelect {
                        options: vec![
                            SelectOption {
                                value: "INTERNAL".to_owned(),
                                label: "Internal".to_owned(),
                            },
                            SelectOption {
                                value: "CONFIDENTIAL".to_owned(),
                                label: "Confidential".to_owned(),
                            },
                        ],
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: Some(StatePath::parse("request.tier").unwrap()),
                        write_to: Some(StatePath::parse("grant.tier").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("regions").unwrap(),
                    label: "Allowed Regions".to_owned(),
                    help_text: String::new(),
                    kind: FieldKind::MultiSelect {
                        options: vec![
                            SelectOption {
                                value: "US".to_owned(),
                                label: "United States".to_owned(),
                            },
                            SelectOption {
                                value: "EU".to_owned(),
                                label: "European Union".to_owned(),
                            },
                            SelectOption {
                                value: "APAC".to_owned(),
                                label: "Asia Pacific".to_owned(),
                            },
                        ],
                        min_items: 1,
                        max_items: Some(2),
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(StatePath::parse("grant.regions").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("expires_at").unwrap(),
                    label: "Expiration Timestamp".to_owned(),
                    help_text: String::new(),
                    kind: FieldKind::DateTime {
                        must_be_future: true,
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(StatePath::parse("grant.expires_at").unwrap()),
                    },
                },
                FormFieldSpec {
                    key: FieldKey::parse("compliance_ack").unwrap(),
                    label: "Compliance Attestation".to_owned(),
                    help_text: String::new(),
                    kind: FieldKind::Attestation {
                        statement: "I attest that this access complies with Caspian policy."
                            .to_owned(),
                    },
                    required: true,
                    binding: StateBinding {
                        read_from: None,
                        write_to: Some(StatePath::parse("review.attested").unwrap()),
                    },
                },
            ],
        }
    }

    #[test]
    fn form_schema_json_roundtrip_preserves_all_field_kinds() {
        let schema = sample_comprehensive_schema();
        let json = schema.to_json_str();
        let reparsed = FormSchema::from_json_str(&json).expect("roundtrip form schema");
        assert_eq!(reparsed, schema);
    }

    #[test]
    fn form_parsing_validates_all_field_kinds_and_collects_errors() {
        let schema = sample_comprehensive_schema();
        let now = 1_760_000_000; // ~2025-10-09

        let valid_json = r#"{
            "rationale": "Quarterly market surveillance analysis",
            "duration_days": 30,
            "fee_bps": 12.25,
            "pii_masked": true,
            "tier": "CONFIDENTIAL",
            "regions": ["US", "EU"],
            "expires_at": "2027-01-15T12:00:00Z",
            "compliance_ack": true
        }"#;
        let sub = schema
            .parse_submission_json(valid_json, now)
            .expect("valid submission");
        assert_eq!(sub.schema_id(), &schema.id);
        assert_eq!(
            sub.get(&FieldKey::parse("duration_days").unwrap()),
            Some(&TypedFieldValue::Integer(30))
        );
        assert_eq!(
            sub.get(&FieldKey::parse("compliance_ack").unwrap()),
            Some(&TypedFieldValue::Attested(true))
        );
        // ReadOnlyContext is ignored on submission
        assert!(sub.get(&FieldKey::parse("dataset_summary").unwrap()).is_none());

        let invalid_json = r#"{
            "rationale": "no",
            "duration_days": 120,
            "fee_bps": 1.234,
            "pii_masked": "maybe",
            "tier": "TOP_SECRET",
            "regions": ["US", "EU", "APAC"],
            "expires_at": "2020-01-01T00:00:00Z",
            "compliance_ack": false
        }"#;
        let errs = schema
            .parse_submission_json(invalid_json, now)
            .expect_err("all invalid fields should fail");
        assert_eq!(errs.len(), 8);
        let err_fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(
            err_fields,
            vec![
                "rationale",
                "duration_days",
                "fee_bps",
                "pii_masked",
                "tier",
                "regions",
                "expires_at",
                "compliance_ack",
            ]
        );
    }

    #[test]
    fn form_bidirectional_hydrate_and_apply_to_workflow_state() {
        let schema = sample_comprehensive_schema();
        let initial_state = r#"{
            "request": {
                "dataset_id": "caspian.trades",
                "duration_days": 45,
                "tier": "CONFIDENTIAL"
            }
        }"#;

        let hydrated = schema.hydrate_from_state_json(initial_state);
        let hydrated_val = JsonValue::parse(&hydrated).expect("valid hydrated json");
        let hmap = hydrated_val.as_object().unwrap();
        assert_eq!(
            hmap.get("dataset_summary").and_then(JsonValue::as_str),
            Some("caspian.trades")
        );
        assert_eq!(
            hmap.get("duration_days").and_then(JsonValue::as_i64),
            Some(45)
        );
        assert_eq!(
            hmap.get("tier").and_then(JsonValue::as_str),
            Some("CONFIDENTIAL")
        );

        let sub = schema
            .parse_submission_json(
                r#"{
                    "rationale": "Approved for desk risk backtesting",
                    "duration_days": 30,
                    "pii_masked": true,
                    "tier": "CONFIDENTIAL",
                    "regions": ["US"],
                    "expires_at": "2027-06-01T00:00:00Z",
                    "compliance_ack": true
                }"#,
                1_760_000_000,
            )
            .expect("valid submission");

        let updated_state = schema
            .apply_submission_to_state_json(initial_state, &sub)
            .expect("commit submission to state");
        let parsed_state = JsonValue::parse(&updated_state).expect("valid updated state");

        // Original request data preserved
        assert_eq!(
            parsed_state
                .get_path(&StatePath::parse("request.dataset_id").unwrap())
                .and_then(JsonValue::as_str),
            Some("caspian.trades")
        );
        // Bound write_to targets committed cleanly
        assert_eq!(
            parsed_state
                .get_path(&StatePath::parse("grant.duration_days").unwrap())
                .and_then(JsonValue::as_i64),
            Some(30)
        );
        assert_eq!(
            parsed_state
                .get_path(&StatePath::parse("grant.pii_masked").unwrap())
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            parsed_state
                .get_path(&StatePath::parse("review.attested").unwrap())
                .and_then(JsonValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn empty_form_schema_parses_empty_submission() {
        let empty = FormSchema::empty(FormSchemaId::parse("ack_only").unwrap(), "Simple Ack");
        let sub = empty
            .parse_submission_json("{}", 1_760_000_000)
            .expect("empty schema accepts empty object");
        assert!(sub.values().is_empty());
        assert_eq!(sub.to_json_str(), "{}");
    }

    #[test]
    fn phase1_typed_adt_fields_roundtrip_validate_and_hydrate_labels() {
        let schema_json = r#"{
            "id": "domain_cert_start",
            "title": "Start Domain SLA Certification",
            "description": "Typed ADT certification fields",
            "fields": [
                {
                    "key": "domain_name",
                    "label": "Domain / Sub-Domain",
                    "kind": { "type": "taxonomy_scope", "constraint": "domain_or_sub_domain" },
                    "required": true,
                    "binding": { "write_to": "domain_name" }
                },
                {
                    "key": "period",
                    "label": "Certification Period",
                    "kind": { "type": "certification_period", "min_year": 2024, "max_year": 2030, "default_current": true },
                    "required": true,
                    "binding": { "write_to": "period" }
                },
                {
                    "key": "scope_notes",
                    "label": "Certification Scope",
                    "kind": { "type": "sla_scope", "source_scope_field": "domain_name", "allow_notes": true },
                    "required": true,
                    "binding": { "write_to": "scope_notes" }
                }
            ]
        }"#;

        let schema = FormSchema::from_json_str(schema_json).expect("schema should parse");
        let roundtripped =
            FormSchema::from_json_str(&schema.to_json_str()).expect("schema roundtrip");
        assert_eq!(roundtripped.fields.len(), 3);

        // Invalid submission: out-of-range year, invalid quarter, empty targets
        let bad = schema.parse_submission_json(
            r#"{
                "domain_name": { "level": "sub_domain", "domain_id": "ig", "sub_domain_id": "" },
                "period": { "year": 999, "quarter": "Q5" },
                "scope_notes": { "targets": [], "additional_notes": "" }
            }"#,
            1_760_000_000,
        );
        let errs = bad.expect_err("invalid ADT payloads must be rejected");
        assert_eq!(errs.len(), 3);

        // Valid structured submission
        let sub = schema
            .parse_submission_json(
                r#"{
                    "domain_name": {
                        "level": "sub_domain",
                        "domain_id": "ig",
                        "sub_domain_id": "ig_market_execution_analytics",
                        "label": "IG / Market & Execution Analytics"
                    },
                    "period": { "year": 2026, "quarter": "Q4", "label": "2026-Q4" },
                    "scope_notes": {
                        "targets": [
                            { "asset_kind": "dataset", "asset_id": "caspian.trades", "sla_dimensions": ["freshness", "completeness"] }
                        ],
                        "additional_notes": "Q4 compliance sign-off"
                    }
                }"#,
                1_760_000_000,
            )
            .expect("valid typed ADT submission");

        let state_after = schema
            .apply_submission_to_state_json("{}", &sub)
            .expect("apply submission to state");

        // Downstream ReadOnlyContext review form projects `.label` cleanly
        let review_schema = FormSchema::from_json_str(
            r#"{
                "id": "domain_cert_review",
                "title": "Review Certification",
                "fields": [
                    { "key": "domain_ctx", "label": "Domain", "kind": { "type": "read_only_context", "format": "badge" }, "binding": { "read_from": "domain_name" } },
                    { "key": "period_ctx", "label": "Period", "kind": { "type": "read_only_context", "format": "badge" }, "binding": { "read_from": "period" } },
                    { "key": "scope_ctx", "label": "Scope", "kind": { "type": "read_only_context", "format": "text" }, "binding": { "read_from": "scope_notes" } }
                ]
            }"#,
        )
        .expect("review schema");

        let hydrated = review_schema.hydrate_from_state_json(&state_after);
        let hval = JsonValue::parse(&hydrated).expect("valid hydrated JSON");
        let hmap = hval.as_object().unwrap();
        assert_eq!(
            hmap.get("domain_ctx").and_then(JsonValue::as_str),
            Some("IG / Market & Execution Analytics")
        );
        assert_eq!(
            hmap.get("period_ctx").and_then(JsonValue::as_str),
            Some("2026-Q4")
        );
        let scope_label = hmap
            .get("scope_ctx")
            .and_then(JsonValue::as_str)
            .expect("scope label string");
        assert!(scope_label.contains("1 asset(s) in scope"));
    }

    #[test]
    fn taxonomy_scope_domain_only_rejects_subdomain() {
        let schema = FormSchema::from_json_str(
            r#"{
                "id": "dom_only_test",
                "title": "Domain Only",
                "fields": [
                    {
                        "key": "scope",
                        "label": "Domain",
                        "kind": { "type": "taxonomy_scope", "constraint": "domain_only" },
                        "required": true
                    }
                ]
            }"#,
        )
        .expect("schema");
        let res = schema.parse_submission_json(
            r#"{ "scope": { "level": "sub_domain", "domain_id": "ig", "sub_domain_id": "ig_fixed_income" } }"#,
            1_760_000_000,
        );
        assert!(res.is_err(), "domain_only must reject sub_domain");
    }

    #[test]
    fn phase2_typed_adt_fields_roundtrip_validate_and_emit_canonical_values() {
        let schema_json = r#"{
            "id": "phase2_test",
            "title": "Phase 2 Typed ADTs",
            "fields": [
                {
                    "key": "dataset",
                    "label": "Dataset",
                    "kind": { "type": "entity_ref", "allowed_kinds": ["dataset"] },
                    "required": true,
                    "binding": { "write_to": "request.dataset" }
                },
                {
                    "key": "column_name",
                    "label": "Column",
                    "kind": { "type": "schema_target", "parent_entity_field": "dataset", "allowed_kinds": ["column"], "allow_custom": true },
                    "required": true,
                    "binding": { "write_to": "request.column_name" }
                },
                {
                    "key": "classification",
                    "label": "Classification",
                    "kind": { "type": "classification", "allowed_tiers": ["INTERNAL", "CONFIDENTIAL"], "show_sod_impact": true },
                    "required": true,
                    "binding": { "write_to": "request.classification" }
                },
                {
                    "key": "ttl_days",
                    "label": "Entitlement TTL",
                    "kind": { "type": "bounded_measure", "measure_kind": "duration_days", "min": 1, "max": 365, "presets": [7, 30, 90, 365] },
                    "required": true,
                    "binding": { "write_to": "grant.ttl_days" }
                }
            ]
        }"#;
        let schema = FormSchema::from_json_str(schema_json).expect("schema should parse");
        let rt = FormSchema::from_json_str(&schema.to_json_str()).expect("roundtrip");
        assert_eq!(rt.fields.len(), 4);

        let bad = schema.parse_submission_json(
            r#"{
                "dataset": "urn:semantic:caspian:asset-management",
                "column_name": "bad col!",
                "classification": "PUBLIC",
                "ttl_days": 500
            }"#,
            1_760_000_000,
        );
        assert_eq!(bad.expect_err("all 4 should fail").len(), 4);

        let sub = schema
            .parse_submission_json(
                r#"{
                    "dataset": "dataset:caspian.trades",
                    "column_name": "column:fee_bps",
                    "classification": "CONFIDENTIAL",
                    "ttl_days": 30
                }"#,
                1_760_000_000,
            )
            .expect("valid submission");
        let state = schema
            .apply_submission_to_state_json("{}", &sub)
            .expect("apply to state");
        let parsed = JsonValue::parse(&state).unwrap();
        assert_eq!(
            parsed
                .get_path(&StatePath::parse("request.dataset").unwrap())
                .and_then(JsonValue::as_str),
            Some("caspian.trades")
        );
        assert_eq!(
            parsed
                .get_path(&StatePath::parse("request.column_name").unwrap())
                .and_then(JsonValue::as_str),
            Some("fee_bps")
        );
        assert_eq!(
            parsed
                .get_path(&StatePath::parse("request.classification").unwrap())
                .and_then(JsonValue::as_str),
            Some("CONFIDENTIAL")
        );
        assert_eq!(
            parsed
                .get_path(&StatePath::parse("grant.ttl_days").unwrap())
                .and_then(JsonValue::as_i64),
            Some(30)
        );
    }

    #[test]
    fn phase3_typed_adts_and_conditional_progressive_disclosure_fields() {
        let schema_json = r#"{
            "id": "phase3_test",
            "title": "Phase 3 ADTs & Conditional",
            "fields": [
                {
                    "key": "proposed_sla",
                    "label": "Proposed SLA",
                    "kind": { "type": "sla_target", "property_field": "sla_property" },
                    "required": true,
                    "binding": { "write_to": "sla.proposed" }
                },
                {
                    "key": "version",
                    "label": "Release Version",
                    "kind": { "type": "semver", "allow_prerelease": true },
                    "required": true,
                    "binding": { "write_to": "release.version" }
                },
                {
                    "key": "venue",
                    "label": "Venue",
                    "kind": { "type": "partition_key" },
                    "required": true,
                    "binding": { "write_to": "incident.venue" }
                },
                {
                    "key": "slice_id",
                    "label": "Slice",
                    "kind": { "type": "slice_ref" },
                    "required": true,
                    "binding": { "write_to": "policy.slice_id" }
                },
                {
                    "key": "trigger_branch",
                    "label": "Include Branch",
                    "kind": { "type": "boolean", "true_label": "Yes", "false_label": "No" },
                    "required": true
                },
                {
                    "key": "branch_secret",
                    "label": "Branch Detail",
                    "kind": { "type": "text", "min_len": 5, "max_len": 100, "multiline": false },
                    "required": true,
                    "visible_when": { "field": "trigger_branch", "equals": "true", "branch_label": "Optional Branch" }
                }
            ]
        }"#;
        let schema = FormSchema::from_json_str(schema_json).expect("schema parses");
        let rt = FormSchema::from_json_str(&schema.to_json_str()).expect("roundtrip");
        assert_eq!(rt.fields.len(), 6);

        // When trigger_branch == false, required conditional field `branch_secret` is skipped cleanly!
        let sub_hidden = schema
            .parse_submission_json(
                r#"{
                    "proposed_sla": "30 minutes",
                    "version": "v1.2.0-rc1",
                    "venue": "NASDAQ",
                    "slice_id": "venue_depth",
                    "trigger_branch": false
                }"#,
                1_760_000_000,
            )
            .expect("hidden conditional field must not fail validation");
        assert!(sub_hidden.get(&FieldKey::parse("branch_secret").unwrap()).is_none());

        // When trigger_branch == true, `branch_secret` is validated and required!
        let sub_missing = schema.parse_submission_json(
            r#"{
                "proposed_sla": "30 minutes",
                "version": "v1.2.0-rc1",
                "venue": "NASDAQ",
                "slice_id": "venue_depth",
                "trigger_branch": true
            }"#,
            1_760_000_000,
        );
        assert!(sub_missing.is_err(), "active conditional required field must validate");
    }
}
