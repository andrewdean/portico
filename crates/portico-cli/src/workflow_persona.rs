//! Pure builders and JSON catalog mergers for `portico g workflow` and `portico g persona`.
//!
//! Enforces "parse, don't validate":
//! - Every generated workflow is built from typed `portico-core` AST nodes & [`FormSchema`]s,
//!   validated via [`ValidatedWorkflowDef::parse`], and round-trip verified through
//!   [`ValidatedWorkflowDef::from_json_str`] before any file plan is returned.
//! - Existing `test-data/workflows.json` and `test-data/persona-experiences.json` catalogs
//!   are parsed via [`JsonValue::parse`], checked for duplicate IDs (rejecting duplicates
//!   unless `--force` is passed), and serialized back as deterministic pretty JSON.

use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;

use portico_core::json::JsonValue;
use portico_core::{
    AssigneeTarget, BranchId, DomainScope, EscalationTier, ExpirationAction, FieldKey, FieldKind,
    FormFieldSpec, FormSchema, FormSchemaId, GuardedBranch, JoinPolicy, ParallelBranch, PersonaId,
    PredicateExpr, QuorumRule, RawWorkflowDef, RecipientSpec, RoleName, SelectOption,
    ServiceActionSpec, SlaPolicy, SliceId, SodPolicy, StateBinding, StatePath, StepId,
    TerminalOutcome, ValidatedWorkflowDef, WorkflowDefId, WorkflowNode, WorkflowVersion,
};

use crate::planner::{CliError, GenPersonaSpec, GenWorkflowSpec, PlannedFile, WorkflowPattern};
use crate::sync_verify::discover_slices;
use crate::templates::human_title;

/// Relative path to the workspace workflow catalog checked by `portico verify`.
pub const WORKFLOWS_CATALOG_REL: &str = "test-data/workflows.json";
/// Relative path to the workspace persona experience catalog.
pub const PERSONA_CATALOG_REL: &str = "test-data/persona-experiences.json";
/// Relative path to the starter externalized persona workflow instance fixture.
pub const WORKFLOW_STARTER_INSTANCE_REL: &str = "test-data/workflow-instances/starter-owner.json";
/// Canonical starter workflow definition ID scaffolded by `portico new --kind portal`.
pub const PORTAL_STARTER_WORKFLOW_ID: &str = "catalog_access_approval";

/// Parse-verified workflow bundle produced by `portico g workflow`.
#[derive(Debug, Clone)]
pub struct GeneratedWorkflowBundle {
    /// Parse-verified workflow definition (`ValidatedWorkflowDef::from_json_str`).
    pub validated: ValidatedWorkflowDef,
    /// Pretty JSON for the workflow `definition` object.
    pub definition_json: String,
    /// Pretty JSON for the `form_schemas` object.
    pub form_schemas_json: String,
    /// Standalone single-workflow JSON document (`{ "definition": ..., "form_schemas": ... }`).
    pub standalone_json: String,
    /// Starter seed instance entry for `test-data/workflows.json`'s `seed_instances` array.
    pub seed_instance: JsonValue,
}

/// Plans `portico g workflow <name>` against an existing workspace directory (reading and merging
/// `<dir>/test-data/workflows.json` if present, without writing anything to disk).
pub fn plan_generate_workflow(
    spec: &GenWorkflowSpec,
    dir: &Path,
    force: bool,
) -> Result<Vec<PlannedFile>, CliError> {
    let owner_slice = resolve_workflow_slice(spec.slice.as_ref(), dir);
    let bundle = build_workflow_bundle(&spec.def_id, &owner_slice, spec.pattern)?;

    let catalog_path = dir.join(WORKFLOWS_CATALOG_REL);
    let existing = read_optional_file(&catalog_path)?;
    let merged_catalog = merge_workflow_catalog(existing.as_deref(), &bundle, force)?;

    Ok(vec![
        PlannedFile::new(
            WORKFLOWS_CATALOG_REL,
            merged_catalog,
            format!(
                "Workflow catalog with '{}' ({} pattern, slice '{}')",
                spec.def_id,
                spec.pattern.as_str(),
                owner_slice
            ),
        ),
        PlannedFile::new(
            format!("workflows/{}.workflow.json", spec.def_id.as_str()),
            bundle.standalone_json,
            format!(
                "Standalone {} workflow definition & typed form schemas",
                spec.pattern.as_str()
            ),
        ),
    ])
}

/// Pure fresh-catalog planner for `GenTarget::Workflow` when invoked without filesystem state.
pub fn plan_workflow_fresh(spec: &GenWorkflowSpec) -> Vec<PlannedFile> {
    let owner_slice = spec
        .slice
        .clone()
        .unwrap_or_else(|| SliceId::parse("governance").expect("valid constant slice id"));
    let bundle = build_workflow_bundle(&spec.def_id, &owner_slice, spec.pattern)
        .expect("generated workflow bundle is valid by construction");
    let catalog = merge_workflow_catalog(None, &bundle, true)
        .expect("fresh workflow catalog merge always succeeds");

    vec![
        PlannedFile::new(
            WORKFLOWS_CATALOG_REL,
            catalog,
            format!(
                "Workflow catalog with '{}' ({} pattern, slice '{}')",
                spec.def_id,
                spec.pattern.as_str(),
                owner_slice
            ),
        ),
        PlannedFile::new(
            format!("workflows/{}.workflow.json", spec.def_id.as_str()),
            bundle.standalone_json,
            format!(
                "Standalone {} workflow definition & typed form schemas",
                spec.pattern.as_str()
            ),
        ),
    ]
}

/// Plans `portico g persona <role>` against an existing workspace directory (reading and merging
/// `<dir>/test-data/persona-experiences.json` if present, without writing anything to disk).
pub fn plan_generate_persona(
    spec: &GenPersonaSpec,
    dir: &Path,
    force: bool,
) -> Result<Vec<PlannedFile>, CliError> {
    let catalog_path = dir.join(PERSONA_CATALOG_REL);
    let existing = read_optional_file(&catalog_path)?;
    let merged = merge_persona_catalog(existing.as_deref(), spec, force)?;

    Ok(vec![PlannedFile::new(
        PERSONA_CATALOG_REL,
        merged,
        format!(
            "Persona experience template for '{}' ({})",
            spec.persona_id,
            spec.scope.label()
        ),
    )])
}

/// Pure fresh-catalog planner for `GenTarget::Persona` when invoked without filesystem state.
pub fn plan_persona_fresh(spec: &GenPersonaSpec) -> Vec<PlannedFile> {
    let catalog = merge_persona_catalog(None, spec, true)
        .expect("fresh persona catalog merge always succeeds");
    vec![PlannedFile::new(
        PERSONA_CATALOG_REL,
        catalog,
        format!(
            "Persona experience template for '{}' ({})",
            spec.persona_id,
            spec.scope.label()
        ),
    )]
}

fn resolve_workflow_slice(explicit: Option<&SliceId>, dir: &Path) -> SliceId {
    if let Some(slice) = explicit {
        return slice.clone();
    }
    if dir.is_dir()
        && let Ok(slices) = discover_slices(dir)
        && let Some(first) = slices.into_iter().next()
    {
        return first.manifest.id;
    }
    SliceId::parse("governance").expect("valid constant slice id")
}

fn read_optional_file(path: &Path) -> Result<Option<String>, CliError> {
    if !path.exists() {
        return Ok(None);
    }
    fs::read_to_string(path)
        .map(Some)
        .map_err(|e| CliError::io(path, e))
}

// ---------------------------------------------------------------------------
// 1. Parse-Don't-Validate Workflow Pattern Builders
// ---------------------------------------------------------------------------

/// Constructs a strongly typed workflow definition + form schemas for `pattern`,
/// verifies it via [`ValidatedWorkflowDef::from_json_str`], and validates the seed instance's
/// `initial_values` against the start form schema.
pub fn build_workflow_bundle(
    def_id: &WorkflowDefId,
    owner_slice: &SliceId,
    pattern: WorkflowPattern,
) -> Result<GeneratedWorkflowBundle, CliError> {
    let (raw, forms, seed_instance) = match pattern {
        WorkflowPattern::Approval => build_approval_pattern(def_id, owner_slice),
        WorkflowPattern::Parallel => build_parallel_pattern(def_id, owner_slice),
        WorkflowPattern::Escalation => build_escalation_pattern(def_id, owner_slice),
    };

    let parsed = ValidatedWorkflowDef::parse(raw, &forms).map_err(|e| {
        CliError::Parse(format!(
            "generated workflow '{def_id}' failed AST validation: {e}"
        ))
    })?;

    let definition_json = parsed.to_json_str();
    let form_schemas_json = parsed.form_schemas_json_str();

    // Parse, don't validate: prove the exact serialized JSON passes `ValidatedWorkflowDef::from_json_str`.
    let validated = ValidatedWorkflowDef::from_json_str(&definition_json, &form_schemas_json)
        .map_err(|e| {
            CliError::Parse(format!(
                "generated workflow '{def_id}' failed JSON round-trip validation: {e}"
            ))
        })?;

    // Also prove the starter seed instance's `initial_values` satisfies the start form schema.
    if let Some(start_fid) = validated.start_form_schema_id()
        && let Some(start_schema) = validated.form_schema(start_fid)
        && let Some(initial_vals) = seed_instance
            .as_object()
            .and_then(|o| o.get("initial_values"))
    {
        start_schema
            .parse_submission_json(&initial_vals.to_compact_string(), 1_700_000_000)
            .map_err(|errs| {
                let joined = errs
                    .into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ");
                CliError::Parse(format!(
                    "generated seed instance for '{def_id}' failed start form validation: {joined}"
                ))
            })?;
    }

    let def_val = JsonValue::parse(&definition_json).map_err(|e| CliError::Parse(e.to_string()))?;
    let forms_val =
        JsonValue::parse(&form_schemas_json).map_err(|e| CliError::Parse(e.to_string()))?;

    let mut standalone = BTreeMap::new();
    standalone.insert("definition".to_owned(), def_val);
    standalone.insert("form_schemas".to_owned(), forms_val);
    let mut standalone_json = JsonValue::Object(standalone).to_pretty_string();
    standalone_json.push('\n');

    Ok(GeneratedWorkflowBundle {
        validated,
        definition_json,
        form_schemas_json,
        standalone_json,
        seed_instance,
    })
}

fn build_approval_pattern(
    def_id: &WorkflowDefId,
    owner_slice: &SliceId,
) -> (RawWorkflowDef, BTreeMap<FormSchemaId, FormSchema>, JsonValue) {
    let title = human_title(def_id.as_str());
    let start_fid = form_id(def_id, "start");
    let review_fid = form_id(def_id, "review");
    let attest_fid = form_id(def_id, "attestation");

    let step_approval = step_id("owner_approval");
    let step_attest = step_id("compliance_attestation");
    let step_emit = step_id("emit_completion_event");
    let step_completed = step_id("completed");
    let step_rejected = step_id("rejected");

    let outbox_topic = owner_slice.kafka_topic(&format!("{}_completed", def_id.as_str()), 1);

    let raw = RawWorkflowDef {
        id: def_id.clone(),
        version: WorkflowVersion::try_new(1).expect("version 1 is non-zero"),
        owner_slice: owner_slice.clone(),
        title: title.clone(),
        description: format!(
            "Governance approval workflow for {title} with NotInitiator SoD enforcement, tiered SLA escalation, mandatory compliance attestation, and transactional outbox event emission."
        ),
        entry_step: step_approval.clone(),
        start_form_schema_id: Some(start_fid.clone()),
        nodes: vec![
            WorkflowNode::Approval {
                id: step_approval,
                title: format!("{title} Owner Approval"),
                assignee: AssigneeTarget::Role(role("data_owner")),
                quorum: QuorumRule::AnyOne,
                sod: SodPolicy::NotInitiator,
                form_schema_id: review_fid.clone(),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(14_400),
                    escalations: vec![EscalationTier {
                        after_secs: nz64_req(portico_core::constants::SECS_PER_DAY),
                        escalate_to: AssigneeTarget::Role(role("data_governor")),
                        notify_message: format!(
                            "{title} approval exceeded 24h Owner SLA — escalated to Data Governor."
                        ),
                    }],
                    expire_after_secs: nz64(259_200),
                    on_expire: ExpirationAction::AutoReject,
                }),
                on_approve: step_attest.clone(),
                on_reject: step_rejected.clone(),
                on_changes_requested: None,
            },
            WorkflowNode::Acknowledgement {
                id: step_attest,
                title: "Compliance & Handling Attestation".to_owned(),
                recipients: RecipientSpec::Single(AssigneeTarget::Role(role("data_consumer"))),
                attestation_form_id: Some(attest_fid.clone()),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(portico_core::constants::SECS_PER_DAY),
                    escalations: Vec::new(),
                    expire_after_secs: nz64(259_200),
                    on_expire: ExpirationAction::AutoReject,
                }),
                next: step_emit.clone(),
            },
            WorkflowNode::ServiceTask {
                id: step_emit,
                title: "Emit Completion Outbox Event".to_owned(),
                action: ServiceActionSpec::EmitOutboxEvent {
                    topic: outbox_topic,
                },
                on_success: step_completed.clone(),
                on_failure: step_rejected.clone(),
            },
            WorkflowNode::Terminal {
                id: step_completed,
                outcome: TerminalOutcome::Completed,
            },
            WorkflowNode::Terminal {
                id: step_rejected,
                outcome: TerminalOutcome::Rejected,
            },
        ],
    };

    let start_form = FormSchema {
        id: start_fid.clone(),
        title: format!("Start {title}"),
        description: "Provide the target resource, priority level, and business justification."
            .to_owned(),
        fields: vec![
            text_field(
                "subject",
                "Target Subject",
                "Canonical resource or dataset identifier.",
                3,
                128,
                false,
                true,
                "request.subject",
            ),
            single_select_field(
                "priority",
                "Priority Tier",
                "Risk and urgency level for reviewer SLA prioritization.",
                vec![
                    select_opt("standard", "Standard"),
                    select_opt("elevated", "Elevated"),
                    select_opt("critical", "Critical"),
                ],
                true,
                "request.priority",
            ),
            text_field(
                "justification",
                "Business Justification",
                "Describe the operational need and compliance context.",
                5,
                500,
                true,
                true,
                "request.justification",
            ),
        ],
    };

    let review_form = FormSchema {
        id: review_fid.clone(),
        title: format!("{title} Review"),
        description: "Verify request context, set effective duration, and record audit rationale."
            .to_owned(),
        fields: vec![
            readonly_field("subject_ctx", "Target Subject", "badge", "request.subject"),
            readonly_field("priority_ctx", "Priority Tier", "badge", "request.priority"),
            readonly_field(
                "justification_ctx",
                "Requester Justification",
                "text",
                "request.justification",
            ),
            FormFieldSpec {
                key: field_key("effective_days"),
                label: "Effective Duration".to_owned(),
                help_text: "Approved duration before recertification.".to_owned(),
                kind: FieldKind::Integer {
                    min: Some(1),
                    max: Some(365),
                    unit: Some("days".to_owned()),
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(state_path("review.effective_days")),
                },
            },
            text_field(
                "review_notes",
                "Reviewer Notes",
                "Record approval rationale or conditions for the immutable audit ledger.",
                5,
                400,
                true,
                true,
                "review.notes",
            ),
        ],
    };

    let attest_form = FormSchema {
        id: attest_fid.clone(),
        title: "Compliance Attestation".to_owned(),
        description: "Confirm governance controls prior to automated outbox activation.".to_owned(),
        fields: vec![
            readonly_field("subject_ctx", "Approved Subject", "badge", "request.subject"),
            FormFieldSpec {
                key: field_key("accepted_terms"),
                label: "Governance Handling Attestation".to_owned(),
                help_text: "Mandatory attestation required before completion.".to_owned(),
                kind: FieldKind::Attestation {
                    statement: "I attest that I will honor all applicable access controls, masking rules, and retention policies.".to_owned(),
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(state_path("attestation.accepted")),
                },
            },
        ],
    };

    let forms = BTreeMap::from([
        (start_fid, start_form),
        (review_fid, review_form),
        (attest_fid, attest_form),
    ]);

    let seed = seed_instance_json(
        def_id,
        "bob",
        1800,
        BTreeMap::from([
            (
                "subject".to_owned(),
                JsonValue::String(format!("{}.primary_asset", owner_slice.as_str())),
            ),
            ("priority".to_owned(), JsonValue::String("elevated".to_owned())),
            (
                "justification".to_owned(),
                JsonValue::String(format!(
                    "Starter approval request for {title} generated via `portico g workflow`."
                )),
            ),
        ]),
    );

    (raw, forms, seed)
}

fn build_parallel_pattern(
    def_id: &WorkflowDefId,
    owner_slice: &SliceId,
) -> (RawWorkflowDef, BTreeMap<FormSchemaId, FormSchema>, JsonValue) {
    let title = human_title(def_id.as_str());
    let start_fid = form_id(def_id, "start");
    let steward_fid = form_id(def_id, "steward_review");
    let governor_fid = form_id(def_id, "governor_review");
    let final_fid = form_id(def_id, "final_approval");

    let step_fork = step_id("parallel_review_fork");
    let step_steward = step_id("steward_review");
    let step_governor = step_id("governor_review");
    let step_final = step_id("final_approval");
    let step_completed = step_id("completed");
    let step_rejected = step_id("rejected");

    let raw = RawWorkflowDef {
        id: def_id.clone(),
        version: WorkflowVersion::try_new(1).expect("version 1 is non-zero"),
        owner_slice: owner_slice.clone(),
        title: title.clone(),
        description: format!(
            "Parallel dual-review workflow for {title} with WaitAll Steward + Governor sign-off barrier followed by final Owner approval."
        ),
        entry_step: step_fork.clone(),
        start_form_schema_id: Some(start_fid.clone()),
        nodes: vec![
            WorkflowNode::ParallelFork {
                id: step_fork,
                branches: vec![
                    ParallelBranch {
                        branch_id: BranchId::parse("steward_branch").expect("valid branch id"),
                        entry_step: step_steward.clone(),
                    },
                    ParallelBranch {
                        branch_id: BranchId::parse("governor_branch").expect("valid branch id"),
                        entry_step: step_governor.clone(),
                    },
                ],
                join_policy: JoinPolicy::WaitAll,
                join_next: step_final.clone(),
            },
            WorkflowNode::HumanTask {
                id: step_steward,
                title: "Data Steward Quality & Contract Review".to_owned(),
                assignee: AssigneeTarget::Role(role("data_steward")),
                form_schema_id: steward_fid.clone(),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(14_400),
                    escalations: vec![EscalationTier {
                        after_secs: nz64_req(portico_core::constants::SECS_PER_DAY),
                        escalate_to: AssigneeTarget::Role(role("data_owner")),
                        notify_message: format!(
                            "{title} Steward review exceeded 24h SLA — escalated to Data Owner."
                        ),
                    }],
                    expire_after_secs: nz64(259_200),
                    on_expire: ExpirationAction::EscalateAndHold(AssigneeTarget::Role(role(
                        "data_owner",
                    ))),
                }),
                next: step_final.clone(),
            },
            WorkflowNode::HumanTask {
                id: step_governor,
                title: "Data Governor Policy & Compliance Review".to_owned(),
                assignee: AssigneeTarget::Role(role("data_governor")),
                form_schema_id: governor_fid.clone(),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(14_400),
                    escalations: vec![EscalationTier {
                        after_secs: nz64_req(portico_core::constants::SECS_PER_DAY),
                        escalate_to: AssigneeTarget::Role(role("data_governor")),
                        notify_message: format!(
                            "{title} Governor review exceeded 24h SLA — reminder escalated."
                        ),
                    }],
                    expire_after_secs: nz64(259_200),
                    on_expire: ExpirationAction::EscalateAndHold(AssigneeTarget::Role(role(
                        "data_governor",
                    ))),
                }),
                next: step_final.clone(),
            },
            WorkflowNode::Approval {
                id: step_final,
                title: format!("{title} Final Approval"),
                assignee: AssigneeTarget::Role(role("data_owner")),
                quorum: QuorumRule::AnyOne,
                sod: SodPolicy::NotInitiator,
                form_schema_id: final_fid.clone(),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(14_400),
                    escalations: vec![EscalationTier {
                        after_secs: nz64_req(portico_core::constants::SECS_PER_DAY),
                        escalate_to: AssigneeTarget::Role(role("data_governor")),
                        notify_message: format!(
                            "{title} final approval exceeded 24h SLA — escalated to Data Governor."
                        ),
                    }],
                    expire_after_secs: nz64(259_200),
                    on_expire: ExpirationAction::AutoReject,
                }),
                on_approve: step_completed.clone(),
                on_reject: step_rejected.clone(),
                on_changes_requested: None,
            },
            WorkflowNode::Terminal {
                id: step_completed,
                outcome: TerminalOutcome::Completed,
            },
            WorkflowNode::Terminal {
                id: step_rejected,
                outcome: TerminalOutcome::Rejected,
            },
        ],
    };

    let start_form = FormSchema {
        id: start_fid.clone(),
        title: format!("Submit {title}"),
        description: "Submit an artifact and change summary for parallel Steward and Governor review."
            .to_owned(),
        fields: vec![
            text_field(
                "artifact_id",
                "Artifact Identifier",
                "Versioned dataset, contract, or slice identifier.",
                3,
                128,
                false,
                true,
                "proposal.artifact_id",
            ),
            text_field(
                "change_summary",
                "Change Summary",
                "Summarize schema, policy, or release changes requiring dual sign-off.",
                5,
                500,
                true,
                true,
                "proposal.change_summary",
            ),
        ],
    };

    let steward_form = FormSchema {
        id: steward_fid.clone(),
        title: "Data Steward Quality Review".to_owned(),
        description: "Confirm data quality metrics, schema contracts, and masking coverage."
            .to_owned(),
        fields: vec![
            readonly_field(
                "artifact_ctx",
                "Artifact Identifier",
                "badge",
                "proposal.artifact_id",
            ),
            readonly_field(
                "summary_ctx",
                "Change Summary",
                "text",
                "proposal.change_summary",
            ),
            FormFieldSpec {
                key: field_key("dq_checks_passed"),
                label: "Quality & Contract Checks Passed?".to_owned(),
                help_text: "Verify freshness, completeness, and schema checks are green.".to_owned(),
                kind: FieldKind::Boolean {
                    true_label: "Yes — All DQ & Contract Checks Passed".to_owned(),
                    false_label: "No — Remediation Needed".to_owned(),
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(state_path("steward_review.dq_checks_passed")),
                },
            },
            text_field(
                "steward_notes",
                "Steward Review Notes",
                "Record sub-domain quality and masking verification details.",
                5,
                400,
                true,
                true,
                "steward_review.notes",
            ),
        ],
    };

    let governor_form = FormSchema {
        id: governor_fid.clone(),
        title: "Data Governor Policy Review".to_owned(),
        description: "Verify Cedar namespace isolation, SoD guardrails, and OBO boundaries."
            .to_owned(),
        fields: vec![
            readonly_field(
                "artifact_ctx",
                "Artifact Identifier",
                "badge",
                "proposal.artifact_id",
            ),
            readonly_field(
                "summary_ctx",
                "Change Summary",
                "text",
                "proposal.change_summary",
            ),
            FormFieldSpec {
                key: field_key("policy_attested"),
                label: "Cedar & OBO Governance Attestation".to_owned(),
                help_text: "Mandatory governor compliance attestation.".to_owned(),
                kind: FieldKind::Attestation {
                    statement: "I confirm that Cedar policies, namespace boundaries, and audit controls satisfy enterprise standards.".to_owned(),
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(state_path("governor_review.policy_attested")),
                },
            },
            text_field(
                "governor_notes",
                "Governor Review Notes",
                "Record policy and compliance findings.",
                5,
                400,
                true,
                true,
                "governor_review.notes",
            ),
        ],
    };

    let final_form = FormSchema {
        id: final_fid.clone(),
        title: format!("{title} Final Approval"),
        description: "Both parallel governance reviews have completed. Authorize final release."
            .to_owned(),
        fields: vec![
            readonly_field(
                "artifact_ctx",
                "Artifact Identifier",
                "badge",
                "proposal.artifact_id",
            ),
            readonly_field(
                "steward_notes_ctx",
                "Steward Notes",
                "text",
                "steward_review.notes",
            ),
            readonly_field(
                "governor_notes_ctx",
                "Governor Notes",
                "text",
                "governor_review.notes",
            ),
            text_field(
                "final_notes",
                "Final Approval Notes",
                "Document final sign-off rationale.",
                5,
                400,
                true,
                true,
                "final_approval.notes",
            ),
        ],
    };

    let forms = BTreeMap::from([
        (start_fid, start_form),
        (steward_fid, steward_form),
        (governor_fid, governor_form),
        (final_fid, final_form),
    ]);

    let seed = seed_instance_json(
        def_id,
        "priya",
        2400,
        BTreeMap::from([
            (
                "artifact_id".to_owned(),
                JsonValue::String(format!("{}.release_v1", owner_slice.as_str())),
            ),
            (
                "change_summary".to_owned(),
                JsonValue::String(format!(
                    "Starter parallel review workflow for {title} generated via `portico g workflow`."
                )),
            ),
        ]),
    );

    (raw, forms, seed)
}

fn build_escalation_pattern(
    def_id: &WorkflowDefId,
    owner_slice: &SliceId,
) -> (RawWorkflowDef, BTreeMap<FormSchemaId, FormSchema>, JsonValue) {
    let title = human_title(def_id.as_str());
    let start_fid = form_id(def_id, "start");
    let triage_fid = form_id(def_id, "triage");
    let sme_fid = form_id(def_id, "sme_resolution");

    let step_triage = step_id("initial_triage");
    let step_route = step_id("route_after_triage");
    let step_sme = step_id("sme_investigation");
    let step_completed = step_id("completed");

    let raw = RawWorkflowDef {
        id: def_id.clone(),
        version: WorkflowVersion::try_new(1).expect("version 1 is non-zero"),
        owner_slice: owner_slice.clone(),
        title: title.clone(),
        description: format!(
            "Time-sensitive triage & escalation workflow for {title} with 2h Data Owner escalation, 24h AutoReject expiration, and conditional SME routing."
        ),
        entry_step: step_triage.clone(),
        start_form_schema_id: Some(start_fid.clone()),
        nodes: vec![
            WorkflowNode::HumanTask {
                id: step_triage,
                title: format!("{title} Initial Triage"),
                assignee: AssigneeTarget::Role(role("data_steward")),
                form_schema_id: triage_fid.clone(),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(portico_core::constants::SECS_PER_HOUR),
                    escalations: vec![EscalationTier {
                        after_secs: nz64_req(7_200),
                        escalate_to: AssigneeTarget::Role(role("data_owner")),
                        notify_message: format!(
                            "{title} triage exceeded 2h SLA — escalated to Data Owner."
                        ),
                    }],
                    expire_after_secs: nz64(portico_core::constants::SECS_PER_DAY),
                    on_expire: ExpirationAction::AutoReject,
                }),
                next: step_route.clone(),
            },
            WorkflowNode::ExclusiveBranch {
                id: step_route,
                branches: vec![GuardedBranch {
                    condition: PredicateExpr::Eq {
                        path: state_path("triage.route_to"),
                        expected: "sme".to_owned(),
                    },
                    target: step_sme.clone(),
                }],
                default_next: step_completed.clone(),
            },
            WorkflowNode::HumanTask {
                id: step_sme,
                title: "Data SME Root-Cause Resolution".to_owned(),
                assignee: AssigneeTarget::Role(role("data_sme")),
                form_schema_id: sme_fid.clone(),
                sla: Some(SlaPolicy {
                    reminder_after_secs: nz64(14_400),
                    escalations: vec![EscalationTier {
                        after_secs: nz64_req(43_200),
                        escalate_to: AssigneeTarget::Role(role("data_owner")),
                        notify_message: format!(
                            "{title} SME investigation exceeded 12h SLA — escalated to Data Owner."
                        ),
                    }],
                    expire_after_secs: nz64(172_800),
                    on_expire: ExpirationAction::AutoReject,
                }),
                next: step_completed.clone(),
            },
            WorkflowNode::Terminal {
                id: step_completed,
                outcome: TerminalOutcome::Completed,
            },
        ],
    };

    let start_form = FormSchema {
        id: start_fid.clone(),
        title: format!("Report {title}"),
        description: "Log an operational or data-quality incident for immediate SLA-tracked triage."
            .to_owned(),
        fields: vec![
            text_field(
                "resource_id",
                "Affected Resource",
                "Dataset, pipeline, or service identifier.",
                3,
                128,
                false,
                true,
                "incident.resource_id",
            ),
            single_select_field(
                "severity",
                "Incident Severity",
                "Severity tier determining escalation urgency.",
                vec![
                    select_opt("low", "Low"),
                    select_opt("medium", "Medium"),
                    select_opt("high", "High"),
                ],
                true,
                "incident.severity",
            ),
            text_field(
                "summary",
                "Incident Summary",
                "Describe observed symptoms, impact window, and affected consumers.",
                5,
                500,
                true,
                true,
                "incident.summary",
            ),
        ],
    };

    let triage_form = FormSchema {
        id: triage_fid.clone(),
        title: "Triage & Routing Decision".to_owned(),
        description: "Assess incident scope and either resolve at triage or route to a Data SME."
            .to_owned(),
        fields: vec![
            readonly_field(
                "resource_ctx",
                "Affected Resource",
                "badge",
                "incident.resource_id",
            ),
            readonly_field("severity_ctx", "Severity", "badge", "incident.severity"),
            readonly_field("summary_ctx", "Incident Summary", "text", "incident.summary"),
            single_select_field(
                "route_to",
                "Routing Decision",
                "Choose 'sme' to escalate for deep-dive Data SME investigation.",
                vec![
                    select_opt("sme", "Escalate to Data SME"),
                    select_opt("resolve", "Resolved at Triage"),
                ],
                true,
                "triage.route_to",
            ),
            text_field(
                "triage_notes",
                "Triage Notes",
                "Document diagnostic findings and next actions.",
                5,
                400,
                true,
                true,
                "triage.notes",
            ),
        ],
    };

    let sme_form = FormSchema {
        id: sme_fid.clone(),
        title: "Data SME Resolution".to_owned(),
        description: "Document root-cause analysis and attest downstream recovery.".to_owned(),
        fields: vec![
            readonly_field(
                "resource_ctx",
                "Affected Resource",
                "badge",
                "incident.resource_id",
            ),
            readonly_field("triage_notes_ctx", "Triage Notes", "text", "triage.notes"),
            text_field(
                "root_cause",
                "Root Cause & Remediation",
                "Explain root cause, fix applied, and preventative checks.",
                5,
                500,
                true,
                true,
                "sme.root_cause",
            ),
            FormFieldSpec {
                key: field_key("verified"),
                label: "Recovery Attestation".to_owned(),
                help_text: "Confirm downstream validation checks are green.".to_owned(),
                kind: FieldKind::Attestation {
                    statement: "I confirm the root cause is resolved and downstream consumers have been verified.".to_owned(),
                },
                required: true,
                binding: StateBinding {
                    read_from: None,
                    write_to: Some(state_path("sme.verified")),
                },
            },
        ],
    };

    let forms = BTreeMap::from([
        (start_fid, start_form),
        (triage_fid, triage_form),
        (sme_fid, sme_form),
    ]);

    let seed = seed_instance_json(
        def_id,
        "elena",
        1200,
        BTreeMap::from([
            (
                "resource_id".to_owned(),
                JsonValue::String(format!("{}.primary_feed", owner_slice.as_str())),
            ),
            ("severity".to_owned(), JsonValue::String("high".to_owned())),
            (
                "summary".to_owned(),
                JsonValue::String(format!(
                    "Starter escalation triage incident for {title} generated via `portico g workflow`."
                )),
            ),
        ]),
    );

    (raw, forms, seed)
}

// ---------------------------------------------------------------------------
// 2. Pure Workflow & Persona JSON Catalog Mergers
// ---------------------------------------------------------------------------

/// Parses an optional existing `test-data/workflows.json` string, checks for duplicate `def_id`
/// (rejecting unless `force == true`), merges `bundle`, and returns clean pretty JSON.
pub fn merge_workflow_catalog(
    existing_json: Option<&str>,
    bundle: &GeneratedWorkflowBundle,
    force: bool,
) -> Result<String, CliError> {
    let mut root_map = match existing_json {
        Some(raw) => {
            let parsed = JsonValue::parse(raw).map_err(|e| {
                CliError::Parse(format!("invalid JSON in {WORKFLOWS_CATALOG_REL}: {e}"))
            })?;
            match parsed {
                JsonValue::Object(map) => map,
                _ => {
                    return Err(CliError::Parse(format!(
                        "{WORKFLOWS_CATALOG_REL} must contain a top-level JSON object"
                    )));
                }
            }
        }
        None => BTreeMap::new(),
    };

    root_map
        .entry("schema_version".to_owned())
        .or_insert_with(|| JsonValue::String("1.0".to_owned()));

    let mut definitions = match root_map.remove("definitions") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(items)) => items,
        Some(_) => {
            return Err(CliError::Parse(format!(
                "{WORKFLOWS_CATALOG_REL}: 'definitions' must be a JSON array"
            )));
        }
    };

    let mut seed_instances = match root_map.remove("seed_instances") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(items)) => items,
        Some(_) => {
            return Err(CliError::Parse(format!(
                "{WORKFLOWS_CATALOG_REL}: 'seed_instances' must be a JSON array"
            )));
        }
    };

    let target_id = bundle.validated.id().as_str();
    let existing_def_idx = definitions.iter().position(|entry| {
        entry
            .as_object()
            .and_then(|o| o.get("definition"))
            .and_then(JsonValue::as_object)
            .and_then(|d| d.get("id"))
            .and_then(JsonValue::as_str)
            == Some(target_id)
    });

    if existing_def_idx.is_some() && !force {
        return Err(CliError::Usage(format!(
            "workflow '{target_id}' already exists in {WORKFLOWS_CATALOG_REL}; pass --force to overwrite it"
        )));
    }

    let def_val =
        JsonValue::parse(&bundle.definition_json).map_err(|e| CliError::Parse(e.to_string()))?;
    let forms_val =
        JsonValue::parse(&bundle.form_schemas_json).map_err(|e| CliError::Parse(e.to_string()))?;
    let new_entry = JsonValue::Object(BTreeMap::from([
        ("definition".to_owned(), def_val),
        ("form_schemas".to_owned(), forms_val),
    ]));

    if let Some(idx) = existing_def_idx {
        definitions[idx] = new_entry;
    } else {
        definitions.push(new_entry);
    }

    let existing_seed_idx = seed_instances.iter().position(|seed| {
        seed.as_object()
            .and_then(|o| o.get("def_id"))
            .and_then(JsonValue::as_str)
            == Some(target_id)
    });

    if let Some(idx) = existing_seed_idx {
        seed_instances[idx] = bundle.seed_instance.clone();
    } else {
        seed_instances.push(bundle.seed_instance.clone());
    }

    root_map.insert("definitions".to_owned(), JsonValue::Array(definitions));
    root_map.insert(
        "seed_instances".to_owned(),
        JsonValue::Array(seed_instances),
    );

    let mut out = JsonValue::Object(root_map).to_pretty_string();
    out.push('\n');
    Ok(out)
}

/// Parses an optional existing `test-data/persona-experiences.json` string, checks for duplicate
/// persona keys (rejecting unless `force == true`), merges `spec`, and returns clean pretty JSON.
pub fn merge_persona_catalog(
    existing_json: Option<&str>,
    spec: &GenPersonaSpec,
    force: bool,
) -> Result<String, CliError> {
    let mut root_map = match existing_json {
        Some(raw) => {
            let parsed = JsonValue::parse(raw).map_err(|e| {
                CliError::Parse(format!("invalid JSON in {PERSONA_CATALOG_REL}: {e}"))
            })?;
            match parsed {
                JsonValue::Object(map) => map,
                _ => {
                    return Err(CliError::Parse(format!(
                        "{PERSONA_CATALOG_REL} must contain a top-level JSON object"
                    )));
                }
            }
        }
        None => BTreeMap::new(),
    };

    root_map
        .entry("schema_version".to_owned())
        .or_insert_with(|| JsonValue::String("1.0".to_owned()));

    let mut personas = match root_map.remove("personas") {
        None | Some(JsonValue::Null) => BTreeMap::new(),
        Some(JsonValue::Object(map)) => map,
        Some(_) => {
            return Err(CliError::Parse(format!(
                "{PERSONA_CATALOG_REL}: 'personas' must be a JSON object"
            )));
        }
    };

    let key = spec.persona_id.as_str();
    if personas.contains_key(key) && !force {
        return Err(CliError::Usage(format!(
            "persona '{key}' already exists in {PERSONA_CATALOG_REL}; pass --force to overwrite it"
        )));
    }

    let entry = build_persona_experience_json(spec)?;
    personas.insert(key.to_owned(), entry);
    root_map.insert("personas".to_owned(), JsonValue::Object(personas));

    let mut out = JsonValue::Object(root_map).to_pretty_string();
    out.push('\n');
    Ok(out)
}

/// Renders the starter `test-data/persona-experiences.json` catalog for `portico new --kind portal`,
/// pre-populated with the `data_owner` persona matching `StarterPortalExtension`.
pub fn render_portal_starter_personas_json() -> String {
    let spec = GenPersonaSpec {
        persona_id: PersonaId::parse("data_owner").expect("valid constant persona id"),
        role: role("data_owner"),
        scope: DomainScope::Enterprise,
    };
    merge_persona_catalog(None, &spec, true)
        .expect("starter persona experience catalog is valid by construction")
}

/// Renders the starter `test-data/workflows.json` catalog for `portico new --kind portal` containing
/// one parse-verified `Approval` workflow targeting `owner_slice`, with `"seed_instances": []`
/// because seed fixtures are externalized under `test-data/workflow-instances/*.json`.
pub fn render_portal_starter_workflows_json(owner_slice: &SliceId) -> String {
    let def_id =
        WorkflowDefId::parse(PORTAL_STARTER_WORKFLOW_ID).expect("valid constant workflow def id");
    let bundle = build_workflow_bundle(&def_id, owner_slice, WorkflowPattern::Approval)
        .expect("starter portal workflow bundle is valid by construction");
    let def_val = JsonValue::parse(&bundle.definition_json)
        .expect("serialized workflow definition is valid JSON");
    let forms_val = JsonValue::parse(&bundle.form_schemas_json)
        .expect("serialized workflow form schemas are valid JSON");

    let entry = JsonValue::Object(BTreeMap::from([
        ("definition".to_owned(), def_val),
        ("form_schemas".to_owned(), forms_val),
    ]));

    let root = JsonValue::Object(BTreeMap::from([
        (
            "schema_version".to_owned(),
            JsonValue::String("1.0".to_owned()),
        ),
        ("definitions".to_owned(), JsonValue::Array(vec![entry])),
        ("seed_instances".to_owned(), JsonValue::Array(Vec::new())),
    ]));

    let mut out = root.to_pretty_string();
    out.push('\n');
    out
}

/// Renders the starter externalized persona workflow instance fixture
/// (`test-data/workflow-instances/starter-owner.json`) targeting [`PORTAL_STARTER_WORKFLOW_ID`].
///
/// Enforces "parse, don't validate": `initial_values` is validated against the starter workflow's
/// start [`FormSchema`] before serialization.
pub fn render_portal_starter_workflow_instance_json(owner_slice: &SliceId) -> String {
    let def_id =
        WorkflowDefId::parse(PORTAL_STARTER_WORKFLOW_ID).expect("valid constant workflow def id");
    let bundle = build_workflow_bundle(&def_id, owner_slice, WorkflowPattern::Approval)
        .expect("starter portal workflow bundle is valid by construction");

    let initial_values = JsonValue::Object(BTreeMap::from([
        (
            "subject".to_owned(),
            JsonValue::String(format!("{}.primary_dataset", owner_slice.as_str())),
        ),
        ("priority".to_owned(), JsonValue::String("elevated".to_owned())),
        (
            "justification".to_owned(),
            JsonValue::String(
                "Starter access request for catalog overview dataset governance review.".to_owned(),
            ),
        ),
    ]));

    if let Some(start_fid) = bundle.validated.start_form_schema_id()
        && let Some(start_schema) = bundle.validated.form_schema(start_fid)
    {
        start_schema
            .parse_submission_json(&initial_values.to_compact_string(), 1_700_000_000)
            .expect("starter workflow instance initial_values must satisfy start form schema");
    }

    let scope = JsonValue::parse(&DomainScope::Enterprise.to_json_str())
        .expect("DomainScope::Enterprise serializes to valid JSON");

    let instance = JsonValue::Object(BTreeMap::from([
        (
            "seed_id".to_owned(),
            JsonValue::String("starter-owner-catalog-access".to_owned()),
        ),
        (
            "def_id".to_owned(),
            JsonValue::String(def_id.as_str().to_owned()),
        ),
        ("initiator_id".to_owned(), JsonValue::String("bob".to_owned())),
        ("scope".to_owned(), scope),
        ("initial_values".to_owned(), initial_values),
        (
            "initial_offset_secs".to_owned(),
            JsonValue::Number(1800_f64),
        ),
        ("replay_steps".to_owned(), JsonValue::Array(Vec::new())),
    ]));

    let root = JsonValue::Object(BTreeMap::from([
        (
            "schema_version".to_owned(),
            JsonValue::String("1.0".to_owned()),
        ),
        (
            "persona".to_owned(),
            JsonValue::String("data_owner".to_owned()),
        ),
        (
            "target_principals".to_owned(),
            JsonValue::Array(vec![JsonValue::String("alice".to_owned())]),
        ),
        (
            "description".to_owned(),
            JsonValue::String(
                "Starter externalized workflow seed targeting the Data Owner landing page and approval inbox."
                    .to_owned(),
            ),
        ),
        ("instances".to_owned(), JsonValue::Array(vec![instance])),
    ]));

    let mut out = root.to_pretty_string();
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// 3. Brand-Neutral Persona Experience Template Builder
// ---------------------------------------------------------------------------

struct PersonaTemplateProfile {
    title: String,
    subtitle: String,
    accent: &'static str,
    kpis: Vec<JsonValue>,
    sections: Vec<JsonValue>,
}

/// Constructs a brand-neutral JSON object for a persona entry in `test-data/persona-experiences.json`.
pub fn build_persona_experience_json(spec: &GenPersonaSpec) -> Result<JsonValue, CliError> {
    let scope_val = JsonValue::parse(&spec.scope.to_json_str())
        .map_err(|e| CliError::Parse(format!("failed to serialize DomainScope: {e}")))?;
    let profile = build_persona_profile(spec.persona_id.as_str(), &spec.scope);

    let mut obj = BTreeMap::new();
    obj.insert(
        "id".to_owned(),
        JsonValue::String(spec.persona_id.as_str().to_owned()),
    );
    obj.insert(
        "role".to_owned(),
        JsonValue::String(spec.role.as_str().to_owned()),
    );
    obj.insert("title".to_owned(), JsonValue::String(profile.title));
    obj.insert("subtitle".to_owned(), JsonValue::String(profile.subtitle));
    obj.insert(
        "visual_accent".to_owned(),
        JsonValue::String(profile.accent.to_owned()),
    );
    obj.insert("scope".to_owned(), scope_val);
    obj.insert("kpis".to_owned(), JsonValue::Array(profile.kpis));
    obj.insert("sections".to_owned(), JsonValue::Array(profile.sections));
    Ok(JsonValue::Object(obj))
}

fn build_persona_profile(persona_id: &str, scope: &DomainScope) -> PersonaTemplateProfile {
    let scope_label = scope.label();
    let inbox_href = format!("/home/{persona_id}#workflow-inbox");

    match persona_id {
        "data_owner" => PersonaTemplateProfile {
            title: "Data Owner".to_owned(),
            subtitle: format!(
                "Executive domain health, SLA accountability, and high-sensitivity access governance for {scope_label}."
            ),
            accent: "owner",
            kpis: vec![
                kpi_card(
                    "domain_dq_score",
                    "Domain DQ Score",
                    "98.4%",
                    "+0.2% vs 7d avg",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "sla_compliance",
                    "Sub-Domain SLAs Met",
                    "4 / 4",
                    "All within budget",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "active_consumers",
                    "Active Consumers",
                    "128",
                    "+9 this month",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "pending_approvals",
                    "Pending Access Sign-Offs",
                    "2",
                    "24h SLA active",
                    "watch",
                    &inbox_href,
                ),
            ],
            sections: vec![
                section_kpi_strip("Domain Health Summary", &format!("Key ownership metrics for {scope_label}")),
                section_health_matrix(
                    "Sub-Domain Rollup",
                    &format!("Steward accountability and quality scores across {scope_label}"),
                    &["Sub-Domain", "Steward", "SLA", "DQ Score", "Status"],
                ),
                section_workflow_inbox(
                    "Owner Approval Inbox",
                    "Pending access approvals, escalations, and governance sign-offs.",
                ),
                section_portlet_grid("Domain Widgets", "Cedar-entitled domain monitoring portlets."),
            ],
        },
        "data_steward" => PersonaTemplateProfile {
            title: "Data Steward".to_owned(),
            subtitle: format!(
                "Sub-domain dataset quality, freshness, schema contracts, and CLS/RLS policy coverage for {scope_label}."
            ),
            accent: "steward",
            kpis: vec![
                kpi_card(
                    "subdomain_dq",
                    "Sub-Domain DQ Score",
                    "97.2%",
                    "0 critical breaches",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "dataset_freshness",
                    "Fresh Datasets",
                    "6 / 6",
                    "All within SLA",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "cls_coverage",
                    "CLS Policy Coverage",
                    "100%",
                    "All sensitive columns tagged",
                    "healthy",
                    "/policies",
                ),
                kpi_card(
                    "open_triage_tasks",
                    "Open Triage Tasks",
                    "1",
                    "2h escalation policy",
                    "watch",
                    &inbox_href,
                ),
            ],
            sections: vec![
                section_kpi_strip("Stewardship Metrics", &format!("Quality and freshness overview for {scope_label}")),
                section_health_matrix(
                    "Dataset Health Matrix",
                    &format!("Freshness, completeness, and schema contracts for {scope_label}"),
                    &["Dataset", "Owner", "Freshness", "Completeness", "CLS Coverage"],
                ),
                section_workflow_inbox(
                    "Steward Review & Triage Inbox",
                    "Schema reviews, DQ incident triage, and CLS/RLS sign-offs.",
                ),
                section_portlet_grid("Stewardship Portlets", "Embedded sub-domain inspection widgets."),
            ],
        },
        "data_sme" => PersonaTemplateProfile {
            title: "Data SME".to_owned(),
            subtitle: format!(
                "Granular column profiling, Arrow/SQL contract integrity, upstream lineage verification, and drift triage for {scope_label}."
            ),
            accent: "sme",
            kpis: vec![
                kpi_card(
                    "schema_drift_alerts",
                    "Schema Drift Alerts",
                    "1",
                    "1 column under review",
                    "watch",
                    "/catalog",
                ),
                kpi_card(
                    "glossary_verified",
                    "Glossary Verified",
                    "95.0%",
                    "2 terms pending sign-off",
                    "healthy",
                    &inbox_href,
                ),
                kpi_card(
                    "lineage_coverage",
                    "Lineage Traced",
                    "100%",
                    "Column-level verified",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "open_sme_reviews",
                    "Assigned SME Reviews",
                    "1",
                    "Impact analysis active",
                    "watch",
                    &inbox_href,
                ),
            ],
            sections: vec![
                section_kpi_strip("Technical Profiling Metrics", &format!("Contract and lineage telemetry for {scope_label}")),
                section_health_matrix(
                    "Column Profiling & Drift Matrix",
                    &format!("Null rates, distinct counts, and upstream lineage for {scope_label}"),
                    &["Column", "SQL / Arrow Type", "Null %", "Classification", "Drift"],
                ),
                section_workflow_inbox(
                    "SME Investigation Inbox",
                    "Schema impact assessments and escalated root-cause tasks.",
                ),
                section_portlet_grid("Profiling Workbench", "Column lineage and schema diff portlets."),
            ],
        },
        "data_governor" | "enterprise_data_governor" => PersonaTemplateProfile {
            title: "Enterprise Data Governor".to_owned(),
            subtitle: format!(
                "Enterprise Cedar policy lifecycle, Separation of Duties enforcement, SHA-256 audit verification, and AI Agent OBO ceilings for {scope_label}."
            ),
            accent: "governor",
            kpis: vec![
                kpi_card(
                    "active_cedar_policies",
                    "Active Cedar Policies",
                    "24",
                    "Zero namespace drift",
                    "healthy",
                    "/policies",
                ),
                kpi_card(
                    "pending_sod_reviews",
                    "Pending SoD Reviews",
                    "1",
                    "NotInitiator enforced",
                    "watch",
                    &inbox_href,
                ),
                kpi_card(
                    "audit_chain_integrity",
                    "Audit Hash Chain",
                    "Verified",
                    "SHA-256 immutable",
                    "healthy",
                    "/audit",
                ),
                kpi_card(
                    "obo_delegations",
                    "Active OBO Agents",
                    "1",
                    "Read-only ceiling active",
                    "healthy",
                    "/agents",
                ),
            ],
            sections: vec![
                section_kpi_strip("Governance Posture", &format!("Enterprise compliance telemetry for {scope_label}")),
                section_callout_list(
                    "Compliance & Guardrail Callouts",
                    "Active SoD gates, OBO capability ceilings, and audit verification notices.",
                ),
                section_workflow_inbox(
                    "Governor Approval & Escalation Inbox",
                    "Policy promotion SoD reviews and SLA-escalated tasks.",
                ),
                section_portlet_grid("Governance Console", "Cedar policy and audit ledger widgets."),
            ],
        },
        "product_creator" => PersonaTemplateProfile {
            title: "Data Product Creator".to_owned(),
            subtitle: format!(
                "Production SLO telemetry, canary rollouts, bundle budgets, and release readiness gates for {scope_label}."
            ),
            accent: "creator",
            kpis: vec![
                kpi_card(
                    "prod_products_healthy",
                    "Prod Products Healthy",
                    "3 / 3",
                    "99.95% avg SLO",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "portfolio_consumers",
                    "Portfolio Consumers",
                    "94",
                    "+12 vs last sprint",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "staging_pipelines",
                    "Staging Releases",
                    "1",
                    "Release gate open",
                    "watch",
                    &inbox_href,
                ),
                kpi_card(
                    "bundle_budget",
                    "Bundle Budget Compliance",
                    "100%",
                    "All widgets < 256 KiB",
                    "healthy",
                    "/ops",
                ),
            ],
            sections: vec![
                section_kpi_strip("Portfolio Telemetry", &format!("SLO and release metrics for {scope_label}")),
                section_lifecycle_board(
                    "Data Product Lifecycle",
                    &format!("Production stability and staging release gates for {scope_label}"),
                ),
                section_workflow_inbox(
                    "Release & Schema Workflow Inbox",
                    "Release readiness approvals and schema evolution acknowledgements.",
                ),
                section_portlet_grid("Creator Widgets", "Live latency, canary, and bundle health portlets."),
            ],
        },
        "data_consumer" => PersonaTemplateProfile {
            title: "Data Consumer".to_owned(),
            subtitle: format!(
                "Entitled datasets, active RLS/CLS visibility policies, and self-service access requests for {scope_label}."
            ),
            accent: "consumer",
            kpis: vec![
                kpi_card(
                    "entitled_datasets",
                    "Entitled Datasets",
                    "4",
                    "Active Cedar grants",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "rls_scope",
                    "RLS Row Scope",
                    "Active",
                    "Policy-enforced",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "cls_policy",
                    "CLS Column Masking",
                    "Enforced",
                    "Sensitive fields protected",
                    "healthy",
                    "/catalog",
                ),
                kpi_card(
                    "open_access_requests",
                    "Open Access Requests",
                    "1",
                    "In approval workflow",
                    "watch",
                    &inbox_href,
                ),
            ],
            sections: vec![
                section_kpi_strip("Entitlement Summary", &format!("Active dataset access overview for {scope_label}")),
                section_health_matrix(
                    "Entitled Datasets",
                    &format!("Accessible datasets and active RLS/CLS policies for {scope_label}"),
                    &["Dataset", "Access Tier", "RLS Scope", "Freshness", "Status"],
                ),
                section_workflow_inbox(
                    "My Requests & Attestations",
                    "Track open access requests and complete pending compliance attestations.",
                ),
                section_portlet_grid("Workspace Portlets", "Entitled analytics and discovery widgets."),
            ],
        },
        custom => {
            let title = human_title(custom);
            PersonaTemplateProfile {
                title: title.clone(),
                subtitle: format!(
                    "Role-tailored workspace metrics, governance workflows, and entitled portlets for {title} ({scope_label})."
                ),
                accent: "consumer",
                kpis: vec![
                    kpi_card(
                        "workspace_health",
                        "Workspace Health",
                        "99.2%",
                        "Within target SLA",
                        "healthy",
                        "/catalog",
                    ),
                    kpi_card(
                        "entitled_assets",
                        "Entitled Assets",
                        "8",
                        "Cedar scoped",
                        "healthy",
                        "/catalog",
                    ),
                    kpi_card(
                        "policy_compliance",
                        "Policy Compliance",
                        "100%",
                        "Zero violations",
                        "healthy",
                        "/policies",
                    ),
                    kpi_card(
                        "pending_tasks",
                        "Pending Workflow Tasks",
                        "0",
                        "Queue clear",
                        "healthy",
                        &inbox_href,
                    ),
                ],
                sections: vec![
                    section_kpi_strip(&format!("{title} Overview"), &format!("Key metrics for {scope_label}")),
                    section_health_matrix(
                        "Scoped Resource Health",
                        &format!("Operational health summary for {scope_label}"),
                        &["Resource", "Owner", "Freshness", "Status"],
                    ),
                    section_workflow_inbox(
                        "Workflow Task Inbox",
                        &format!("Assigned approvals, tasks, and attestations for {title}."),
                    ),
                    section_portlet_grid(
                        "Entitled Portlets",
                        "Cedar-pruned widgets matching this persona's affinities.",
                    ),
                ],
            }
        }
    }
}

fn kpi_card(
    id: &str,
    label: &str,
    value: &str,
    delta: &str,
    tone: &str,
    href: &str,
) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("id".to_owned(), JsonValue::String(id.to_owned())),
        ("label".to_owned(), JsonValue::String(label.to_owned())),
        ("value".to_owned(), JsonValue::String(value.to_owned())),
        ("delta".to_owned(), JsonValue::String(delta.to_owned())),
        ("tone".to_owned(), JsonValue::String(tone.to_owned())),
        ("href".to_owned(), JsonValue::String(href.to_owned())),
    ]))
}

fn section_kpi_strip(title: &str, subtitle: &str) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("kind".to_owned(), JsonValue::String("kpi_strip".to_owned())),
        ("title".to_owned(), JsonValue::String(title.to_owned())),
        ("subtitle".to_owned(), JsonValue::String(subtitle.to_owned())),
        ("cards".to_owned(), JsonValue::Array(Vec::new())),
    ]))
}

fn section_health_matrix(title: &str, subtitle: &str, columns: &[&str]) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        (
            "kind".to_owned(),
            JsonValue::String("health_matrix".to_owned()),
        ),
        ("title".to_owned(), JsonValue::String(title.to_owned())),
        ("subtitle".to_owned(), JsonValue::String(subtitle.to_owned())),
        (
            "columns".to_owned(),
            JsonValue::Array(
                columns
                    .iter()
                    .map(|c| JsonValue::String((*c).to_owned()))
                    .collect(),
            ),
        ),
        ("rows".to_owned(), JsonValue::Array(Vec::new())),
    ]))
}

fn section_workflow_inbox(title: &str, subtitle: &str) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        (
            "kind".to_owned(),
            JsonValue::String("workflow_inbox".to_owned()),
        ),
        ("title".to_owned(), JsonValue::String(title.to_owned())),
        ("subtitle".to_owned(), JsonValue::String(subtitle.to_owned())),
        ("show_timer_tick".to_owned(), JsonValue::Bool(true)),
        ("include_closed".to_owned(), JsonValue::Bool(false)),
        (
            "empty_message".to_owned(),
            JsonValue::String("No pending workflow tasks for this persona.".to_owned()),
        ),
    ]))
}

fn section_lifecycle_board(title: &str, subtitle: &str) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        (
            "kind".to_owned(),
            JsonValue::String("lifecycle_board".to_owned()),
        ),
        ("title".to_owned(), JsonValue::String(title.to_owned())),
        ("subtitle".to_owned(), JsonValue::String(subtitle.to_owned())),
        (
            "lanes".to_owned(),
            JsonValue::Array(vec![
                JsonValue::Object(BTreeMap::from([
                    ("id".to_owned(), JsonValue::String("production".to_owned())),
                    (
                        "title".to_owned(),
                        JsonValue::String("In Production".to_owned()),
                    ),
                    (
                        "subtitle".to_owned(),
                        JsonValue::String("Live SLO-monitored products".to_owned()),
                    ),
                    ("tone".to_owned(), JsonValue::String("healthy".to_owned())),
                    ("items".to_owned(), JsonValue::Array(Vec::new())),
                ])),
                JsonValue::Object(BTreeMap::from([
                    ("id".to_owned(), JsonValue::String("staging".to_owned())),
                    (
                        "title".to_owned(),
                        JsonValue::String("In Development / Staging".to_owned()),
                    ),
                    (
                        "subtitle".to_owned(),
                        JsonValue::String("Canary and release-gate candidates".to_owned()),
                    ),
                    ("tone".to_owned(), JsonValue::String("watch".to_owned())),
                    ("items".to_owned(), JsonValue::Array(Vec::new())),
                ])),
            ]),
        ),
    ]))
}

fn section_callout_list(title: &str, subtitle: &str) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        (
            "kind".to_owned(),
            JsonValue::String("callout_list".to_owned()),
        ),
        ("title".to_owned(), JsonValue::String(title.to_owned())),
        ("subtitle".to_owned(), JsonValue::String(subtitle.to_owned())),
        ("items".to_owned(), JsonValue::Array(Vec::new())),
    ]))
}

fn section_portlet_grid(title: &str, subtitle: &str) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        (
            "kind".to_owned(),
            JsonValue::String("portlet_grid".to_owned()),
        ),
        ("title".to_owned(), JsonValue::String(title.to_owned())),
        ("subtitle".to_owned(), JsonValue::String(subtitle.to_owned())),
        ("slots".to_owned(), JsonValue::Array(Vec::new())),
        (
            "include_manifest_affinities".to_owned(),
            JsonValue::Bool(true),
        ),
    ]))
}

// ---------------------------------------------------------------------------
// 4. Concise Typed AST Construction Helpers
// ---------------------------------------------------------------------------

fn nz64(secs: u64) -> Option<NonZeroU64> {
    NonZeroU64::new(secs)
}

fn nz64_req(secs: u64) -> NonZeroU64 {
    NonZeroU64::new(secs).expect("constant SLA duration must be > 0")
}

fn step_id(raw: &str) -> StepId {
    StepId::parse(raw).expect("constant StepId is valid")
}

fn role(raw: &str) -> RoleName {
    RoleName::parse(raw).expect("constant RoleName is valid")
}

fn field_key(raw: &str) -> FieldKey {
    FieldKey::parse(raw).expect("constant FieldKey is valid")
}

fn state_path(raw: &str) -> StatePath {
    StatePath::parse(raw).expect("constant StatePath is valid")
}

fn form_id(def_id: &WorkflowDefId, suffix: &str) -> FormSchemaId {
    let max_prefix = 64usize.saturating_sub(suffix.len() + 1);
    let prefix = &def_id.as_str()[..def_id.as_str().len().min(max_prefix)];
    let trimmed = prefix.trim_end_matches(['_', '-']);
    let candidate = if trimmed.is_empty() {
        suffix.to_owned()
    } else {
        format!("{trimmed}_{suffix}")
    };
    FormSchemaId::parse(&candidate).expect("derived FormSchemaId is always valid")
}

fn select_opt(value: &str, label: &str) -> SelectOption {
    SelectOption {
        value: value.to_owned(),
        label: label.to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn text_field(
    key: &str,
    label: &str,
    help_text: &str,
    min_len: usize,
    max_len: usize,
    multiline: bool,
    required: bool,
    write_to: &str,
) -> FormFieldSpec {
    FormFieldSpec {
        key: field_key(key),
        label: label.to_owned(),
        help_text: help_text.to_owned(),
        kind: FieldKind::Text {
            min_len,
            max_len,
            multiline,
        },
        required,
        binding: StateBinding {
            read_from: None,
            write_to: Some(state_path(write_to)),
        },
    }
}

fn single_select_field(
    key: &str,
    label: &str,
    help_text: &str,
    options: Vec<SelectOption>,
    required: bool,
    write_to: &str,
) -> FormFieldSpec {
    FormFieldSpec {
        key: field_key(key),
        label: label.to_owned(),
        help_text: help_text.to_owned(),
        kind: FieldKind::SingleSelect { options },
        required,
        binding: StateBinding {
            read_from: None,
            write_to: Some(state_path(write_to)),
        },
    }
}

fn readonly_field(key: &str, label: &str, format: &str, read_from: &str) -> FormFieldSpec {
    FormFieldSpec {
        key: field_key(key),
        label: label.to_owned(),
        help_text: String::new(),
        kind: FieldKind::ReadOnlyContext {
            format: format.to_owned(),
        },
        required: false,
        binding: StateBinding {
            read_from: Some(state_path(read_from)),
            write_to: None,
        },
    }
}

#[allow(clippy::cast_precision_loss)]
fn seed_instance_json(
    def_id: &WorkflowDefId,
    initiator_id: &str,
    initial_offset_secs: u64,
    initial_values: BTreeMap<String, JsonValue>,
) -> JsonValue {
    let scope = JsonValue::Object(BTreeMap::from([(
        "kind".to_owned(),
        JsonValue::String("enterprise".to_owned()),
    )]));
    JsonValue::Object(BTreeMap::from([
        (
            "def_id".to_owned(),
            JsonValue::String(def_id.as_str().to_owned()),
        ),
        (
            "initiator_id".to_owned(),
            JsonValue::String(initiator_id.to_owned()),
        ),
        ("scope".to_owned(), scope),
        ("initial_values".to_owned(), JsonValue::Object(initial_values)),
        (
            "initial_offset_secs".to_owned(),
            JsonValue::Number(initial_offset_secs as f64),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_workflow_patterns_build_and_round_trip_validate() {
        let slice = SliceId::parse("governance").expect("valid slice");
        for (name, pattern) in [
            ("access_approval", WorkflowPattern::Approval),
            ("dual_release_gate", WorkflowPattern::Parallel),
            ("dq_sla_escalation", WorkflowPattern::Escalation),
        ] {
            let def_id = WorkflowDefId::parse(name).expect("valid def id");
            let bundle = build_workflow_bundle(&def_id, &slice, pattern)
                .unwrap_or_else(|e| panic!("pattern {pattern:?} failed: {e}"));
            assert_eq!(bundle.validated.id(), &def_id);
            assert_eq!(bundle.validated.owner_slice(), &slice);

            let reparsed = ValidatedWorkflowDef::from_json_str(
                &bundle.definition_json,
                &bundle.form_schemas_json,
            )
            .expect("round-trip JSON must validate cleanly");
            assert_eq!(reparsed.id(), &def_id);
        }
    }

    #[test]
    fn workflow_catalog_merge_preserves_existing_and_guards_duplicates() {
        let slice = SliceId::parse("governance").expect("valid slice");
        let wf1 = build_workflow_bundle(
            &WorkflowDefId::parse("wf_one").unwrap(),
            &slice,
            WorkflowPattern::Approval,
        )
        .unwrap();
        let wf2 = build_workflow_bundle(
            &WorkflowDefId::parse("wf_two").unwrap(),
            &slice,
            WorkflowPattern::Parallel,
        )
        .unwrap();

        let first = merge_workflow_catalog(None, &wf1, false).expect("create catalog");
        let second = merge_workflow_catalog(Some(&first), &wf2, false).expect("merge second");
        let parsed = JsonValue::parse(&second).expect("valid merged JSON");
        let defs = parsed
            .as_object()
            .and_then(|o| o.get("definitions"))
            .and_then(JsonValue::as_array)
            .expect("definitions array");
        assert_eq!(defs.len(), 2);

        // Duplicate without `--force` must return an actionable usage error.
        let dup_err = merge_workflow_catalog(Some(&second), &wf1, false)
            .expect_err("duplicate def_id without --force must fail");
        assert!(dup_err.to_string().contains("already exists"));
        assert!(dup_err.to_string().contains("--force"));

        // Duplicate WITH `--force` replaces in place without growing array length.
        let wf1_replaced = build_workflow_bundle(
            &WorkflowDefId::parse("wf_one").unwrap(),
            &slice,
            WorkflowPattern::Escalation,
        )
        .unwrap();
        let forced =
            merge_workflow_catalog(Some(&second), &wf1_replaced, true).expect("force replace");
        let parsed_forced = JsonValue::parse(&forced).expect("valid forced JSON");
        let defs_forced = parsed_forced
            .as_object()
            .and_then(|o| o.get("definitions"))
            .and_then(JsonValue::as_array)
            .expect("definitions array");
        assert_eq!(defs_forced.len(), 2);
    }

    #[test]
    fn persona_catalog_merge_preserves_existing_and_guards_duplicates() {
        let p1 = GenPersonaSpec {
            persona_id: PersonaId::parse("data_steward").unwrap(),
            role: RoleName::parse("data_steward").unwrap(),
            scope: DomainScope::SubDomain {
                domain: "Finance".to_owned(),
                sub_domain: "Treasury".to_owned(),
            },
        };
        let p2 = GenPersonaSpec {
            persona_id: PersonaId::parse("compliance_auditor").unwrap(),
            role: RoleName::parse("compliance_auditor").unwrap(),
            scope: DomainScope::Enterprise,
        };

        let first = merge_persona_catalog(None, &p1, false).expect("create persona catalog");
        let second =
            merge_persona_catalog(Some(&first), &p2, false).expect("merge custom persona");
        let parsed = JsonValue::parse(&second).expect("valid persona JSON");
        let personas = parsed
            .as_object()
            .and_then(|o| o.get("personas"))
            .and_then(JsonValue::as_object)
            .expect("personas map");
        assert_eq!(personas.len(), 2);
        assert!(personas.contains_key("data_steward"));
        assert!(personas.contains_key("compliance_auditor"));

        // Duplicate without `--force` must fail.
        let err = merge_persona_catalog(Some(&second), &p1, false)
            .expect_err("duplicate persona without --force must fail");
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn portal_starter_test_data_builders_are_valid_and_brand_neutral() {
        let slice = SliceId::parse("catalog_overview").expect("valid slice");
        let personas = render_portal_starter_personas_json();
        let workflows = render_portal_starter_workflows_json(&slice);
        let instance = render_portal_starter_workflow_instance_json(&slice);

        let personas_val = JsonValue::parse(&personas).expect("valid persona JSON");
        assert!(
            personas_val
                .as_object()
                .and_then(|o| o.get("personas"))
                .and_then(JsonValue::as_object)
                .is_some_and(|m| m.contains_key("data_owner"))
        );

        let workflows_val = JsonValue::parse(&workflows).expect("valid workflows JSON");
        let defs = workflows_val
            .as_object()
            .and_then(|o| o.get("definitions"))
            .and_then(JsonValue::as_array)
            .expect("definitions array");
        assert_eq!(defs.len(), 1);
        let inline_seeds = workflows_val
            .as_object()
            .and_then(|o| o.get("seed_instances"))
            .and_then(JsonValue::as_array)
            .expect("seed_instances array");
        assert!(
            inline_seeds.is_empty(),
            "starter workflows.json keeps inline seed_instances empty"
        );

        let inst_val = JsonValue::parse(&instance).expect("valid starter-owner.json");
        let inst_obj = inst_val.as_object().expect("top-level object");
        assert_eq!(
            inst_obj.get("persona").and_then(JsonValue::as_str),
            Some("data_owner")
        );
        let instances = inst_obj
            .get("instances")
            .and_then(JsonValue::as_array)
            .expect("instances array");
        assert_eq!(instances.len(), 1);
        assert_eq!(
            instances[0]
                .as_object()
                .and_then(|o| o.get("def_id"))
                .and_then(JsonValue::as_str),
            Some(PORTAL_STARTER_WORKFLOW_ID)
        );

        for content in [&personas, &workflows, &instance] {
            let lower = content.to_ascii_lowercase();
            assert!(!lower.contains("caspian"), "must contain zero Caspian references");
            assert!(!lower.contains("nasdaq"), "must contain zero trading references");
        }
    }
}
