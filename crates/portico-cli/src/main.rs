//! `portico` — Rails-like Vertical-Slice Generator, Anti-Drift Sync, and Architectural Fitness CLI
//! for the `Portico` Portal & Vertical-Slice Micro-Frontend Platform.

mod doctor;
mod planner;
mod sync_verify;
mod templates;
mod workflow_persona;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use portico_core::{
    ActionName, CapabilityManifest, CompositionPolicy, DomainScope, RoleName, RoutePattern,
    ServiceTransport, SliceId, SliceImpl, VisualAccent, WidgetRuntime, WidgetTag,
};

use crate::doctor::run_doctor;
use crate::planner::{
    ArrowMode, CapabilityKind, CliCommand, CliError, DeploySet, DeployTarget,
    ExecutionOpts, GenCapabilitySpec, GenDeploySpec,
    GenKafkaSpec, GenMigrationSpec, GenPersonaSpec, GenRoleSpec, GenRpcSpec, GenSearchSpec,
    GenSliceSpec, GenTarget, GenWidgetSpec, GenWorkflowSpec,
    IdempotencyStore,
    KafkaDirection, MountKind, NavGroup, NewSpec, PersonaScopeKind, PlanSummary, ProjectKind,
    ResourceSet, RpcProtocol, SliceTopology, UiFramework, WorkflowPattern, apply_plan,
    default_roles, normalize_persona_role, normalize_slice_id, normalize_workflow_def_id,
    parse_roles_csv, plan_generate, plan_generate_widget, plan_new, to_kebab_case, to_snake_case,
};
use crate::sync_verify::{plan_sync, verify_workspace};

const USAGE: &str = "\
portico 0.1.0 — Rails-like Portico Portal & Vertical-Slice CLI

USAGE:
  portico new <name> --kind <cli|service|bff|portal|widget|slice> [OPTIONS]
  portico generate <subgenerator> <name> [OPTIONS]   (alias: portico g)
  portico workflow replay-projections [--portal <url>] [--principal <slug>] [--tenant <id>] [--token <jwt>]
  portico sync [dir] [--dry-run]
  portico verify [dir]
  portico doctor [dir] [--live]

SUBGENERATORS (`portico g`):
  slice <name>         Vertical slice (Domain.roc, Service, UI, Cedar, migrations)
  widget <tag>         Pure Roc Web Component [--runtime=roc-wc|scoped-wc|iframe] [--slice=<id>]
  capability <Action>  Cedar policy + opaque Cap := + expect tests
  rpc <Name>           ConnectRPC / gRPC Protobuf contract + handler stub
  migration <name>     Slice-scoped PostgreSQL migration (`slice_<slice>`)
  kafka <Event>        Kafka Protobuf event schema + producer/consumer stub
  search <Entity>      Qdrant hybrid search & facet registration fragment
  role <RoleName>      Extensible Cedar role + [data-role] visual accent
  workflow <name>      Validated workflow DAG + typed forms [--pattern=approval|parallel|escalation] [--slice=<id>]
  persona <role>       Persona experience template [--scope=enterprise|domain|subdomain|portfolio] [--domain=<name>] [--sub-domain=<name>]
  deploy               Kubernetes / Kustomize / Helm + mTLS / OTel / KEDA / Strimzi
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args).and_then(run) {
        Ok(output) => {
            if !output.is_empty() {
                print!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

/// Executes a parsed `CliCommand` and returns formatted terminal output.
pub fn run(cmd: CliCommand) -> Result<String, CliError> {
    match cmd {
        CliCommand::Help => Ok(USAGE.to_owned()),
        CliCommand::Version => Ok(format!("portico {}\n", env!("CARGO_PKG_VERSION"))),
        CliCommand::New(spec) => {
            let files = plan_new(&spec);
            let summary = apply_plan(&spec.out_dir, &files, spec.exec.dry_run, spec.exec.force)?;
            Ok(summary.to_string())
        }
        CliCommand::Generate { target, dir, exec } => match &target {
            GenTarget::Widget(spec) => {
                let plan = plan_generate_widget(spec, &dir, exec.force)?;
                let mut entries =
                    apply_plan(&dir, &plan.scaffold_files, exec.dry_run, exec.force)?.entries;
                let merged = apply_plan(&dir, &plan.merged_files, exec.dry_run, true)?;
                entries.extend(merged.entries);
                let summary = PlanSummary {
                    root: dir,
                    dry_run: exec.dry_run,
                    entries,
                };
                Ok(summary.to_string())
            }
            GenTarget::Workflow(spec) => {
                let files = workflow_persona::plan_generate_workflow(spec, &dir, exec.force)?;
                let summary = apply_plan(&dir, &files, exec.dry_run, true)?;
                Ok(summary.to_string())
            }
            GenTarget::Persona(spec) => {
                let files = workflow_persona::plan_generate_persona(spec, &dir, exec.force)?;
                let summary = apply_plan(&dir, &files, exec.dry_run, true)?;
                Ok(summary.to_string())
            }
            _ => {
                let prefix = resolve_slice_prefix(&dir, &target);
                let files = plan_generate(&target, &prefix);
                let summary = apply_plan(&dir, &files, exec.dry_run, exec.force)?;
                Ok(summary.to_string())
            }
        },
        CliCommand::Sync { dir, dry_run } => {
            let files = plan_sync(&dir)?;
            // `portico sync` deterministically regenerates derived ops & portal artifacts.
            let summary = apply_plan(&dir, &files, dry_run, true)?;
            Ok(summary.to_string())
        }
        CliCommand::Verify { dir } => {
            let report = verify_workspace(&dir)?;
            let rendered = report.to_string();
            if report.is_ok() {
                Ok(rendered)
            } else {
                Err(CliError::VerifyFailed(rendered))
            }
        }
        CliCommand::Doctor { dir, live } => {
            let report = run_doctor(&dir, live)?;
            let rendered = report.to_string();
            if report.is_ok() {
                Ok(rendered)
            } else {
                Err(CliError::VerifyFailed(rendered))
            }
        }
        CliCommand::WorkflowReplayProjections {
            portal,
            principal,
            tenant,
            token,
        } => run_workflow_replay_projections(
            &portal,
            &principal,
            tenant.as_deref(),
            token.as_deref(),
        ),
    }
}

fn run_workflow_replay_projections(
    portal: &str,
    principal: &str,
    tenant: Option<&str>,
    token: Option<&str>,
) -> Result<String, CliError> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let base = portal.trim().trim_end_matches('/');
    let without_scheme = base.strip_prefix("http://").ok_or_else(|| {
        CliError::Usage("workflow replay-projections requires an http:// portal URL".to_owned())
    })?;
    let (host_port, base_path) = without_scheme
        .split_once('/')
        .map_or((without_scheme, ""), |(hp, rest)| (hp, rest));
    let prefix = if base_path.is_empty() {
        String::new()
    } else {
        format!("/{}", base_path.trim_matches('/'))
    };
    let mut query = format!("principal={principal}");
    if let Some(t) = tenant.filter(|s| !s.trim().is_empty()) {
        query.push_str("&tenant=");
        query.push_str(t.trim());
    }
    let path = format!("{prefix}/api/workflows/replay-projections?{query}");

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nContent-Length: 0\r\nConnection: close\r\n"
    );
    if let Some(jwt) = token.filter(|s| !s.trim().is_empty()) {
        req.push_str("Authorization: Bearer ");
        req.push_str(jwt.trim());
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(host_port).map_err(|source| CliError::Io {
        path: PathBuf::from(host_port),
        source,
    })?;
    stream.write_all(req.as_bytes()).map_err(|source| CliError::Io {
        path: PathBuf::from(&path),
        source,
    })?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|source| CliError::Io {
        path: PathBuf::from(&path),
        source,
    })?;

    let status_line = raw.lines().next().unwrap_or_default();
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b.trim());
    if !status_line.contains(" 200 ") && !status_line.contains(" 201 ") {
        return Err(CliError::Usage(format!(
            "portal replay-projections failed ({status_line}): {body}"
        )));
    }
    Ok(format!(
        "==> Replayed relational ADT workflow projections\n{body}\n"
    ))
}

fn resolve_slice_prefix(dir: &Path, target: &GenTarget) -> String {
    let target_slice = match target {
        GenTarget::Widget(w) => w.slice.as_ref(),
        GenTarget::Capability(c) => Some(&c.slice),
        GenTarget::Rpc(r) => Some(&r.slice),
        GenTarget::Migration(m) => Some(&m.slice),
        GenTarget::Kafka(k) => Some(&k.slice),
        GenTarget::Search(s) => Some(&s.slice),
        GenTarget::Slice(_)
        | GenTarget::Role(_)
        | GenTarget::Workflow(_)
        | GenTarget::Persona(_)
        | GenTarget::Deploy(_) => None,
    };

    let Some(slice) = target_slice else {
        return String::new();
    };

    // If `<dir>/portico-slice.json` belongs to `slice`, generate directly inside `<dir>`.
    let manifest_path = dir.join("portico-slice.json");
    if let Ok(raw) = std::fs::read_to_string(&manifest_path)
        && let Ok(manifest) = CapabilityManifest::from_json(&raw)
        && manifest.id == *slice
    {
        return String::new();
    }

    format!("slices/{}", slice.as_str())
}

// ---------------------------------------------------------------------------
// Zero-Dependency Parse-Don't-Validate CLI Parser
// ---------------------------------------------------------------------------

/// Parses raw CLI arguments (excluding argv[0]) into a strongly typed `CliCommand`.
pub fn parse_args(args: &[String]) -> Result<CliCommand, CliError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help);
    };

    match first {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "-V" | "--version" | "version" => Ok(CliCommand::Version),
        "new" => parse_new(&args[1..]),
        "generate" | "g" => parse_generate(&args[1..]),
        "workflow" => parse_workflow_cmd(&args[1..]),
        "sync" => parse_sync(&args[1..]),
        "verify" => parse_verify(&args[1..]),
        "doctor" => parse_doctor(&args[1..]),
        other => Err(CliError::Usage(format!(
            "unknown subcommand '{other}'; expected new|generate|g|workflow|sync|verify|doctor"
        ))),
    }
}

fn parse_workflow_cmd(args: &[String]) -> Result<CliCommand, CliError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "missing workflow subcommand; expected `replay-projections`".to_owned(),
        ));
    };
    if sub == "-h" || sub == "--help" {
        return Ok(CliCommand::Help);
    }
    if sub != "replay-projections" {
        return Err(CliError::Usage(format!(
            "unknown workflow subcommand '{sub}'; expected `replay-projections`"
        )));
    }
    let mut portal = "http://127.0.0.1:3040".to_owned();
    let mut principal = "carol".to_owned();
    let mut tenant: Option<String> = None;
    let mut token: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--portal" => {
                take_value(args, &mut i, inline_val, "--portal")?.clone_into(&mut portal);
            }
            "--principal" => {
                take_value(args, &mut i, inline_val, "--principal")?.clone_into(&mut principal);
            }
            "--tenant" => {
                tenant = Some(take_value(args, &mut i, inline_val, "--tenant")?.to_owned());
            }
            "--token" => {
                token = Some(take_value(args, &mut i, inline_val, "--token")?.to_owned());
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for `portico workflow replay-projections`"
                )));
            }
        }
        i += 1;
    }
    Ok(CliCommand::WorkflowReplayProjections {
        portal,
        principal,
        tenant,
        token,
    })
}

fn parse_new(args: &[String]) -> Result<CliCommand, CliError> {
    let mut name: Option<String> = None;
    let mut kind: Option<ProjectKind> = None;
    let mut lang = SliceImpl::Roc;
    let mut ui = UiFramework::Wa;
    let mut runtime: Option<WidgetRuntime> = None;
    let mut transport: Option<ServiceTransport> = None;
    let mut resources = ResourceSet::default();
    let mut roles: Option<Vec<RoleName>> = None;
    let mut agent_obo = false;
    let mut zoomable = false;
    let mut deploy = DeploySet::default();
    let mut out_dir: Option<PathBuf> = None;
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--kind" => {
                let v = take_value(args, &mut i, inline_val, "--kind")?;
                kind = Some(ProjectKind::from_str(v)?);
            }
            "--lang" => {
                let v = take_value(args, &mut i, inline_val, "--lang")?;
                lang = parse_lang(v)?;
            }
            "--ui" => {
                let v = take_value(args, &mut i, inline_val, "--ui")?;
                ui = UiFramework::from_str(v)?;
            }
            "--runtime" => {
                let v = take_value(args, &mut i, inline_val, "--runtime")?;
                runtime = Some(parse_runtime(v)?);
            }
            "--transport" => {
                let v = take_value(args, &mut i, inline_val, "--transport")?;
                transport = Some(parse_transport(v)?);
            }
            "--resources" => {
                let v = take_value(args, &mut i, inline_val, "--resources")?;
                resources = resources.union(ResourceSet::parse_csv(v)?);
            }
            "--roles" => {
                let v = take_value(args, &mut i, inline_val, "--roles")?;
                roles = Some(parse_roles_csv(v)?);
            }
            "--agent-obo" => agent_obo = true,
            "--zoomable" => zoomable = true,
            "--deploy" => {
                let v = take_value(args, &mut i, inline_val, "--deploy")?;
                let parsed = DeploySet::parse_csv(v)?;
                deploy = DeploySet {
                    k8s: deploy.k8s || parsed.k8s,
                    mtls: deploy.mtls || parsed.mtls,
                    strimzi: deploy.strimzi || parsed.strimzi,
                    otel: deploy.otel || parsed.otel,
                    keda: deploy.keda || parsed.keda,
                };
            }
            "--out" => {
                let v = take_value(args, &mut i, inline_val, "--out")?;
                out_dir = Some(PathBuf::from(v));
            }
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown flag '{other}' for `portico new`")));
            }
            positional => {
                if name.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra positional argument '{positional}' for `portico new`"
                    )));
                }
                name = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let raw_name = name.ok_or_else(|| {
        CliError::Usage("`portico new` requires a <name> positional argument".to_owned())
    })?;
    let kind = kind.ok_or_else(|| {
        CliError::Usage(
            "`portico new` requires --kind <cli|service|bff|portal|widget|slice>".to_owned(),
        )
    })?;
    let slice_id = normalize_slice_id(&raw_name)?;
    let is_polyglot_html = matches!(lang, SliceImpl::Python | SliceImpl::Node);
    let default_runtime = if is_polyglot_html && matches!(kind, ProjectKind::Slice | ProjectKind::Widget) {
        WidgetRuntime::RenderSlot
    } else {
        WidgetRuntime::RocWc
    };
    let default_transport = match kind {
        ProjectKind::Bff => ServiceTransport::Http,
        ProjectKind::Service | ProjectKind::Slice if is_polyglot_html => ServiceTransport::Http,
        ProjectKind::Service => ServiceTransport::ConnectRpc,
        ProjectKind::Portal | ProjectKind::Slice | ProjectKind::Widget | ProjectKind::Cli => {
            ServiceTransport::InProcess
        }
    };
    let out_dir = out_dir.unwrap_or_else(|| PathBuf::from(&raw_name));

    Ok(CliCommand::New(NewSpec {
        raw_name,
        slice_id,
        kind,
        lang,
        ui,
        runtime: runtime.unwrap_or(default_runtime),
        transport: transport.unwrap_or(default_transport),
        resources,
        roles: roles.unwrap_or_else(default_roles),
        agent_obo,
        zoomable,
        deploy,
        out_dir,
        exec,
    }))
}

fn parse_generate(args: &[String]) -> Result<CliCommand, CliError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "`portico generate` requires a subgenerator: slice|widget|capability|rpc|migration|kafka|search|role|workflow|persona|deploy"
                .to_owned(),
        ));
    };

    match sub {
        "-h" | "--help" => Ok(CliCommand::Help),
        "slice" => parse_gen_slice(&args[1..]),
        "widget" => parse_gen_widget(&args[1..]),
        "capability" => parse_gen_capability(&args[1..]),
        "rpc" => parse_gen_rpc(&args[1..]),
        "migration" => parse_gen_migration(&args[1..]),
        "kafka" => parse_gen_kafka(&args[1..]),
        "search" => parse_gen_search(&args[1..]),
        "role" => parse_gen_role(&args[1..]),
        "workflow" => parse_gen_workflow(&args[1..]),
        "persona" => parse_gen_persona(&args[1..]),
        "deploy" => parse_gen_deploy(&args[1..]),
        other => Err(CliError::Usage(format!(
            "unknown generator '{other}'; expected slice|widget|capability|rpc|migration|kafka|search|role|workflow|persona|deploy"
        ))),
    }
}

fn parse_gen_slice(args: &[String]) -> Result<CliCommand, CliError> {
    let mut name: Option<String> = None;
    let mut topology: Option<SliceTopology> = None;
    let mut lang = SliceImpl::Roc;
    let mut ui = UiFramework::Wa;
    let mut runtime: Option<WidgetRuntime> = None;
    let mut transport: Option<ServiceTransport> = None;
    let mut resources = ResourceSet::default();
    let mut screen = CompositionPolicy::Fixed;
    let mut nav_group = NavGroup::Govern;
    let mut roles: Option<Vec<RoleName>> = None;
    let mut agent_obo = false;
    let mut zoomable = false;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--in-process" => topology = Some(SliceTopology::InProcess),
            "--standalone" => topology = Some(SliceTopology::Standalone),
            "--lang" => lang = parse_lang(take_value(args, &mut i, inline_val, "--lang")?)?,
            "--ui" => ui = UiFramework::from_str(take_value(args, &mut i, inline_val, "--ui")?)?,
            "--runtime" => {
                runtime = Some(parse_runtime(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--runtime",
                )?)?);
            }
            "--transport" => {
                transport = Some(parse_transport(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--transport",
                )?)?);
            }
            "--resources" => {
                let v = take_value(args, &mut i, inline_val, "--resources")?;
                resources = resources.union(ResourceSet::parse_csv(v)?);
            }
            "--screen" => {
                screen = parse_composition(take_value(args, &mut i, inline_val, "--screen")?)?;
            }
            "--nav-group" => {
                nav_group =
                    NavGroup::from_str(take_value(args, &mut i, inline_val, "--nav-group")?)?;
            }
            "--roles" => {
                roles = Some(parse_roles_csv(take_value(args, &mut i, inline_val, "--roles")?)?);
            }
            "--agent-obo" => agent_obo = true,
            "--zoomable" => zoomable = true,
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g slice`"
                )));
            }
            positional => assign_positional(&mut name, positional, "portico g slice")?,
        }
        i += 1;
    }

    let raw = name.ok_or_else(|| CliError::Usage("`portico g slice` requires <name>".to_owned()))?;
    let slice_id = normalize_slice_id(&raw)?;
    let is_polyglot_html = matches!(lang, SliceImpl::Python | SliceImpl::Node);
    let effective_runtime = runtime.unwrap_or(if is_polyglot_html {
        WidgetRuntime::RenderSlot
    } else {
        WidgetRuntime::RocWc
    });
    let effective_topology = topology.unwrap_or(if is_polyglot_html {
        SliceTopology::Standalone
    } else {
        SliceTopology::InProcess
    });
    let effective_transport = transport.unwrap_or(if is_polyglot_html {
        ServiceTransport::Http
    } else {
        ServiceTransport::ConnectRpc
    });

    Ok(CliCommand::Generate {
        target: GenTarget::Slice(GenSliceSpec {
            slice_id,
            topology: effective_topology,
            lang,
            ui,
            runtime: effective_runtime,
            transport: effective_transport,
            resources,
            screen,
            nav_group,
            roles: roles.unwrap_or_else(default_roles),
            agent_obo,
            zoomable,
        }),
        dir,
        exec,
    })
}

fn parse_gen_widget(args: &[String]) -> Result<CliCommand, CliError> {
    let mut raw_tag: Option<String> = None;
    let mut slice: Option<SliceId> = None;
    let mut runtime = WidgetRuntime::RocWc;
    let mut mount = MountKind::None;
    let mut arrow_mode: Option<ArrowMode> = None;
    let mut zoomable = false;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--runtime" => {
                runtime = parse_runtime(take_value(args, &mut i, inline_val, "--runtime")?)?;
            }
            "--mount" => {
                mount = MountKind::from_str(take_value(args, &mut i, inline_val, "--mount")?)?;
            }
            "--arrow-mode" => {
                arrow_mode = Some(ArrowMode::from_str(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--arrow-mode",
                )?)?);
            }
            "--zoomable" => zoomable = true,
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g widget`"
                )));
            }
            positional => assign_positional(&mut raw_tag, positional, "portico g widget")?,
        }
        i += 1;
    }

    let raw = raw_tag.ok_or_else(|| CliError::Usage("`portico g widget` requires <tag>".to_owned()))?;
    let tag = WidgetTag::parse(&raw)
        .map_err(|e| CliError::Usage(format!("invalid widget tag '{raw}': {e}")))?;

    Ok(CliCommand::Generate {
        target: GenTarget::Widget(GenWidgetSpec {
            tag,
            slice,
            runtime,
            mount,
            arrow_mode,
            zoomable,
        }),
        dir,
        exec,
    })
}

fn parse_gen_capability(args: &[String]) -> Result<CliCommand, CliError> {
    let mut raw_action: Option<String> = None;
    let mut slice: Option<SliceId> = None;
    let mut kind = CapabilityKind::Cmd;
    let mut roles: Option<Vec<RoleName>> = None;
    let mut agent_obo = false;
    let mut require_human_approval = false;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--kind" => {
                kind = CapabilityKind::from_str(take_value(args, &mut i, inline_val, "--kind")?)?;
            }
            "--roles" => {
                roles = Some(parse_roles_csv(take_value(args, &mut i, inline_val, "--roles")?)?);
            }
            "--agent-obo" => agent_obo = true,
            "--require-human-approval" => require_human_approval = true,
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g capability`"
                )));
            }
            positional => assign_positional(&mut raw_action, positional, "portico g capability")?,
        }
        i += 1;
    }

    let raw = raw_action
        .ok_or_else(|| CliError::Usage("`portico g capability` requires <Action>".to_owned()))?;
    let action = ActionName::parse(&raw)
        .map_err(|e| CliError::Usage(format!("invalid action '{raw}': {e}")))?;
    let slice = slice.ok_or_else(|| {
        CliError::Usage("`portico g capability` requires --slice <name>".to_owned())
    })?;

    Ok(CliCommand::Generate {
        target: GenTarget::Capability(GenCapabilitySpec {
            action,
            slice,
            kind,
            roles: roles.unwrap_or_else(default_roles),
            agent_obo,
            require_human_approval,
        }),
        dir,
        exec,
    })
}

fn parse_gen_rpc(args: &[String]) -> Result<CliCommand, CliError> {
    let mut name: Option<String> = None;
    let mut slice: Option<SliceId> = None;
    let mut protocol = RpcProtocol::Connect;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--protocol" => {
                protocol =
                    RpcProtocol::from_str(take_value(args, &mut i, inline_val, "--protocol")?)?;
            }
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g rpc`"
                )));
            }
            positional => assign_positional(&mut name, positional, "portico g rpc")?,
        }
        i += 1;
    }

    let name = validate_simple_ident(
        name.ok_or_else(|| CliError::Usage("`portico g rpc` requires <Name>".to_owned()))?,
        "RPC name",
    )?;
    let slice = slice
        .ok_or_else(|| CliError::Usage("`portico g rpc` requires --slice <name>".to_owned()))?;

    Ok(CliCommand::Generate {
        target: GenTarget::Rpc(GenRpcSpec {
            name,
            slice,
            protocol,
        }),
        dir,
        exec,
    })
}

fn parse_gen_migration(args: &[String]) -> Result<CliCommand, CliError> {
    let mut name: Option<String> = None;
    let mut slice: Option<SliceId> = None;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g migration`"
                )));
            }
            positional => assign_positional(&mut name, positional, "portico g migration")?,
        }
        i += 1;
    }

    let raw = name.ok_or_else(|| CliError::Usage("`portico g migration` requires <name>".to_owned()))?;
    let name = validate_simple_ident(to_snake_case(&raw), "migration name")?;
    let slice = slice
        .ok_or_else(|| CliError::Usage("`portico g migration` requires --slice <name>".to_owned()))?;

    Ok(CliCommand::Generate {
        target: GenTarget::Migration(GenMigrationSpec { name, slice }),
        dir,
        exec,
    })
}

fn parse_gen_kafka(args: &[String]) -> Result<CliCommand, CliError> {
    let mut event: Option<String> = None;
    let mut slice: Option<SliceId> = None;
    let mut direction = KafkaDirection::Produce;
    let mut outbox = false;
    let mut idempotency = IdempotencyStore::Postgres;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--produce" => direction = KafkaDirection::Produce,
            "--consume" => direction = KafkaDirection::Consume,
            "--outbox" => outbox = true,
            "--idempotency" => {
                idempotency = IdempotencyStore::from_str(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--idempotency",
                )?)?;
            }
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g kafka`"
                )));
            }
            positional => assign_positional(&mut event, positional, "portico g kafka")?,
        }
        i += 1;
    }

    let event = validate_simple_ident(
        event.ok_or_else(|| CliError::Usage("`portico g kafka` requires <Event>".to_owned()))?,
        "Kafka event name",
    )?;
    let slice = slice
        .ok_or_else(|| CliError::Usage("`portico g kafka` requires --slice <name>".to_owned()))?;

    Ok(CliCommand::Generate {
        target: GenTarget::Kafka(GenKafkaSpec {
            event,
            slice,
            direction,
            outbox,
            idempotency,
        }),
        dir,
        exec,
    })
}

fn parse_gen_search(args: &[String]) -> Result<CliCommand, CliError> {
    let mut entity: Option<String> = None;
    let mut slice: Option<SliceId> = None;
    let mut facets: Vec<String> = Vec::new();
    let mut deep_link: Option<RoutePattern> = None;
    let mut drawer = false;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--facets" => {
                let raw = take_value(args, &mut i, inline_val, "--facets")?;
                facets = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(to_snake_case)
                    .collect();
            }
            "--deep-link" => {
                let raw = take_value(args, &mut i, inline_val, "--deep-link")?;
                deep_link = Some(RoutePattern::parse(raw).map_err(|e| {
                    CliError::Usage(format!("invalid --deep-link '{raw}': {e}"))
                })?);
            }
            "--drawer" => drawer = true,
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g search`"
                )));
            }
            positional => assign_positional(&mut entity, positional, "portico g search")?,
        }
        i += 1;
    }

    let entity = validate_simple_ident(
        entity.ok_or_else(|| CliError::Usage("`portico g search` requires <Entity>".to_owned()))?,
        "search entity",
    )?;
    let slice = slice
        .ok_or_else(|| CliError::Usage("`portico g search` requires --slice <name>".to_owned()))?;
    if facets.is_empty() {
        facets = vec!["status".to_owned(), "domain".to_owned()];
    }
    let deep_link = deep_link.unwrap_or_else(|| {
        RoutePattern::parse(format!("/discover/{}/{{id}}", to_kebab_case(slice.as_str())))
            .expect("derived deep link is valid")
    });

    Ok(CliCommand::Generate {
        target: GenTarget::Search(GenSearchSpec {
            entity,
            slice,
            facets,
            deep_link,
            drawer,
        }),
        dir,
        exec,
    })
}

fn parse_gen_role(args: &[String]) -> Result<CliCommand, CliError> {
    let mut raw_role: Option<String> = None;
    let mut visual_accent = VisualAccent::Consumer;
    let mut inherits: Option<RoleName> = None;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--visual-accent" => {
                let raw = take_value(args, &mut i, inline_val, "--visual-accent")?;
                visual_accent = VisualAccent::from_str(raw).map_err(|e| {
                    CliError::Usage(format!("invalid --visual-accent '{raw}': {e}"))
                })?;
            }
            "--inherits" => {
                let raw = take_value(args, &mut i, inline_val, "--inherits")?;
                let norm = raw.to_ascii_lowercase().replace('-', "_");
                inherits = Some(RoleName::parse(&norm).map_err(|e| {
                    CliError::Usage(format!("invalid --inherits role '{raw}': {e}"))
                })?);
            }
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g role`"
                )));
            }
            positional => assign_positional(&mut raw_role, positional, "portico g role")?,
        }
        i += 1;
    }

    let raw = raw_role.ok_or_else(|| CliError::Usage("`portico g role` requires <RoleName>".to_owned()))?;
    let norm = raw.to_ascii_lowercase().replace('-', "_");
    let role = RoleName::parse(&norm)
        .map_err(|e| CliError::Usage(format!("invalid role name '{raw}': {e}")))?;

    Ok(CliCommand::Generate {
        target: GenTarget::Role(GenRoleSpec {
            role,
            visual_accent,
            inherits,
        }),
        dir,
        exec,
    })
}

fn parse_gen_workflow(args: &[String]) -> Result<CliCommand, CliError> {
    let mut raw_name: Option<String> = None;
    let mut pattern = WorkflowPattern::Approval;
    let mut slice: Option<SliceId> = None;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--pattern" => {
                pattern =
                    WorkflowPattern::from_str(take_value(args, &mut i, inline_val, "--pattern")?)?;
            }
            "--slice" => {
                slice = Some(normalize_slice_id(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--slice",
                )?)?);
            }
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g workflow`"
                )));
            }
            positional => assign_positional(&mut raw_name, positional, "portico g workflow")?,
        }
        i += 1;
    }

    let raw = raw_name
        .ok_or_else(|| CliError::Usage("`portico g workflow` requires <name>".to_owned()))?;
    let def_id = normalize_workflow_def_id(&raw)?;

    Ok(CliCommand::Generate {
        target: GenTarget::Workflow(GenWorkflowSpec {
            def_id,
            pattern,
            slice,
        }),
        dir,
        exec,
    })
}

fn parse_gen_persona(args: &[String]) -> Result<CliCommand, CliError> {
    let mut raw_role: Option<String> = None;
    let mut scope_kind: Option<PersonaScopeKind> = None;
    let mut domain: Option<String> = None;
    let mut sub_domain: Option<String> = None;
    let mut team: Option<String> = None;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--scope" => {
                scope_kind = Some(PersonaScopeKind::from_str(take_value(
                    args,
                    &mut i,
                    inline_val,
                    "--scope",
                )?)?);
            }
            "--domain" => {
                let v = take_value(args, &mut i, inline_val, "--domain")?.trim();
                if v.is_empty() {
                    return Err(CliError::Usage("--domain cannot be empty".to_owned()));
                }
                domain = Some(v.to_owned());
            }
            "--sub-domain" | "--subdomain" => {
                let v = take_value(args, &mut i, inline_val, "--sub-domain")?.trim();
                if v.is_empty() {
                    return Err(CliError::Usage("--sub-domain cannot be empty".to_owned()));
                }
                sub_domain = Some(v.to_owned());
            }
            "--team" => {
                let v = take_value(args, &mut i, inline_val, "--team")?.trim();
                if v.is_empty() {
                    return Err(CliError::Usage("--team cannot be empty".to_owned()));
                }
                team = Some(v.to_owned());
            }
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico g persona`"
                )));
            }
            positional => assign_positional(&mut raw_role, positional, "portico g persona")?,
        }
        i += 1;
    }

    let raw = raw_role
        .ok_or_else(|| CliError::Usage("`portico g persona` requires <role>".to_owned()))?;
    let (persona_id, role) = normalize_persona_role(&raw)?;
    let scope = build_persona_domain_scope(
        persona_id.as_str(),
        scope_kind,
        domain,
        sub_domain,
        team,
    );

    Ok(CliCommand::Generate {
        target: GenTarget::Persona(GenPersonaSpec {
            persona_id,
            role,
            scope,
        }),
        dir,
        exec,
    })
}

fn build_persona_domain_scope(
    persona_id: &str,
    explicit_kind: Option<PersonaScopeKind>,
    domain: Option<String>,
    sub_domain: Option<String>,
    team: Option<String>,
) -> DomainScope {
    let resolved_kind = explicit_kind.unwrap_or_else(|| {
        if sub_domain.is_some() {
            PersonaScopeKind::SubDomain
        } else if team.is_some() {
            PersonaScopeKind::Portfolio
        } else if domain.is_some() {
            PersonaScopeKind::Domain
        } else {
            match persona_id {
                "data_owner" => PersonaScopeKind::Domain,
                "data_steward" | "data_sme" | "data_consumer" => PersonaScopeKind::SubDomain,
                "product_creator" => PersonaScopeKind::Portfolio,
                _ => PersonaScopeKind::Enterprise,
            }
        }
    });

    match resolved_kind {
        PersonaScopeKind::Enterprise => DomainScope::Enterprise,
        PersonaScopeKind::Domain => DomainScope::Domain {
            domain: domain.unwrap_or_else(|| "Core Data Domain".to_owned()),
        },
        PersonaScopeKind::SubDomain => DomainScope::SubDomain {
            domain: domain.unwrap_or_else(|| "Core Data Domain".to_owned()),
            sub_domain: sub_domain.unwrap_or_else(|| "Core Sub-Domain".to_owned()),
        },
        PersonaScopeKind::Portfolio => DomainScope::ProductPortfolio {
            team: team
                .or(domain)
                .unwrap_or_else(|| "Data Product Engineering".to_owned()),
            product_ids: vec![
                "core.analytics_product".to_owned(),
                "core.reference_catalog".to_owned(),
            ],
        },
    }
}

fn parse_gen_deploy(args: &[String]) -> Result<CliCommand, CliError> {
    let mut target = DeployTarget::K8s;
    let mut mtls = false;
    let mut otel = false;
    let mut keda = false;
    let mut strimzi = false;
    let mut dir = PathBuf::from(".");
    let mut exec = ExecutionOpts::default();

    let mut i = 0;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            "--target" => {
                target = DeployTarget::from_str(take_value(args, &mut i, inline_val, "--target")?)?;
            }
            "--mtls" => mtls = true,
            "--otel" => otel = true,
            "--keda" => keda = true,
            "--strimzi" => strimzi = true,
            "--dir" => dir = PathBuf::from(take_value(args, &mut i, inline_val, "--dir")?),
            "--dry-run" => exec.dry_run = true,
            "--force" => exec.force = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown argument '{other}' for `portico g deploy`"
                )));
            }
        }
        i += 1;
    }

    Ok(CliCommand::Generate {
        target: GenTarget::Deploy(GenDeploySpec {
            target,
            mtls,
            otel,
            keda,
            strimzi,
        }),
        dir,
        exec,
    })
}

fn parse_sync(args: &[String]) -> Result<CliCommand, CliError> {
    let mut dir: Option<PathBuf> = None;
    let mut dry_run = false;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--dry-run" => dry_run = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico sync`"
                )));
            }
            positional => {
                if dir.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra argument '{positional}' for `portico sync`"
                    )));
                }
                dir = Some(PathBuf::from(positional));
            }
        }
    }

    Ok(CliCommand::Sync {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        dry_run,
    })
}

fn parse_verify(args: &[String]) -> Result<CliCommand, CliError> {
    let mut dir: Option<PathBuf> = None;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico verify`"
                )));
            }
            positional => {
                if dir.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra argument '{positional}' for `portico verify`"
                    )));
                }
                dir = Some(PathBuf::from(positional));
            }
        }
    }

    Ok(CliCommand::Verify {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
    })
}

fn parse_doctor(args: &[String]) -> Result<CliCommand, CliError> {
    let mut dir: Option<PathBuf> = None;
    let mut live = false;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--live" => live = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown flag '{other}' for `portico doctor`"
                )));
            }
            positional => {
                if dir.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra argument '{positional}' for `portico doctor`"
                    )));
                }
                dir = Some(PathBuf::from(positional));
            }
        }
    }

    Ok(CliCommand::Doctor {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        live,
    })
}

// ---------------------------------------------------------------------------
// Argument Parsing Helpers
// ---------------------------------------------------------------------------

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--")
        && let Some((flag, val)) = arg.split_once('=')
    {
        return (flag, Some(val));
    }
    (arg, None)
}

fn take_value<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> Result<&'a str, CliError> {
    if let Some(val) = inline {
        return Ok(val);
    }
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("flag '{flag}' requires a value")))
}

fn assign_positional(
    slot: &mut Option<String>,
    val: &str,
    context: &str,
) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Usage(format!(
            "unexpected extra positional argument '{val}' for `{context}`"
        )));
    }
    *slot = Some(val.to_owned());
    Ok(())
}

fn parse_lang(raw: &str) -> Result<SliceImpl, CliError> {
    match raw {
        "roc" => Ok(SliceImpl::Roc),
        "rust" => Ok(SliceImpl::Rust),
        "python" | "py" => Ok(SliceImpl::Python),
        "node" | "ts" | "typescript" => Ok(SliceImpl::Node),
        other => Err(CliError::Usage(format!(
            "invalid --lang '{other}': expected 'roc', 'rust', 'python' (py), or 'node' (ts|typescript)"
        ))),
    }
}

fn parse_runtime(raw: &str) -> Result<WidgetRuntime, CliError> {
    match raw {
        "roc-wc" => Ok(WidgetRuntime::RocWc),
        "scoped-wc" => Ok(WidgetRuntime::ScopedWc),
        "iframe" => Ok(WidgetRuntime::Iframe),
        "render-slot" => Ok(WidgetRuntime::RenderSlot),
        other => Err(CliError::Usage(format!(
            "invalid --runtime '{other}': expected roc-wc|scoped-wc|iframe|render-slot"
        ))),
    }
}

fn parse_transport(raw: &str) -> Result<ServiceTransport, CliError> {
    match raw {
        "in-process" => Ok(ServiceTransport::InProcess),
        "http" => Ok(ServiceTransport::Http),
        "connect" | "connectrpc" => Ok(ServiceTransport::ConnectRpc),
        "grpc" => Ok(ServiceTransport::Grpc),
        "arrow-flight" => Ok(ServiceTransport::ArrowFlight),
        other => Err(CliError::Usage(format!(
            "invalid --transport '{other}': expected in-process|http|connect|grpc|arrow-flight"
        ))),
    }
}

fn parse_composition(raw: &str) -> Result<CompositionPolicy, CliError> {
    match raw {
        "fixed" => Ok(CompositionPolicy::Fixed),
        "configurable" => Ok(CompositionPolicy::Configurable),
        "composable" => Ok(CompositionPolicy::Composable),
        other => Err(CliError::Usage(format!(
            "invalid --screen '{other}': expected fixed|configurable|composable"
        ))),
    }
}

fn validate_simple_ident(raw: String, label: &str) -> Result<String, CliError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CliError::Usage(format!(
            "invalid {label} '{raw}': must be non-empty ASCII alphanumeric, '_', or '-'"
        )));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "portico-cli-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn portico_new_works_for_all_six_project_kinds_and_dry_run() {
        let base = temp_test_dir("all-kinds");
        let kinds = ["cli", "service", "bff", "portal", "widget", "slice"];

        for kind in kinds {
            let out = base.join(kind);
            let out_str = out.to_string_lossy().into_owned();

            // Dry run writes nothing to disk
            let dry_cmd = parse_args(&argv(&[
                "new",
                "access-requests",
                "--kind",
                kind,
                "--lang",
                "roc",
                "--ui",
                "wa",
                "--resources",
                "postgres,valkey,kafka,qdrant",
                "--roles",
                "data_owner,data_governor",
                "--agent-obo",
                "--zoomable",
                "--deploy",
                "k8s,mtls,strimzi,otel,keda",
                "--out",
                &out_str,
                "--dry-run",
            ]))
            .expect("parse dry-run");
            let dry_out = run(dry_cmd).expect("run dry-run");
            assert!(dry_out.contains("DRY-RUN"));
            assert!(!out.exists(), "dry-run must not create {kind} directory");

            // Real run creates expected files
            let real_cmd = parse_args(&argv(&[
                "new",
                "access-requests",
                "--kind",
                kind,
                "--lang",
                "roc",
                "--ui",
                "daisy",
                "--transport",
                "connect",
                "--resources",
                "postgres,valkey,kafka,qdrant",
                "--roles",
                "data_owner,data_governor",
                "--agent-obo",
                "--zoomable",
                "--deploy",
                "k8s,mtls,strimzi,otel,keda",
                "--out",
                &out_str,
            ]))
            .expect("parse real run");
            let real_out = run(real_cmd).expect("run real");
            assert!(real_out.contains("APPLIED"));
            assert!(out.exists(), "{kind} directory must exist");

            // Kinds that produce portico-slice.json must pass `portico verify`
            if matches!(kind, "portal" | "slice" | "service" | "widget") {
                let verify_cmd = parse_args(&argv(&["verify", &out_str])).expect("parse verify");
                let report = run(verify_cmd).expect("generated project must pass portico verify");
                assert!(report.contains("[PASS]"), "verify report for {kind}: {report}");
            }

            // Every Roc-capable scaffold emits root `main.roc` -> `./target/roc-forge/std/main.roc`
            // and `.gitignore` ignoring `target/`.
            let main_roc = fs::read_to_string(out.join("main.roc"))
                .unwrap_or_else(|e| panic!("{kind} must emit root main.roc: {e}"));
            assert!(
                main_roc.contains("web: \"./target/roc-forge/std/main.roc\""),
                "{kind} main.roc must map web -> ./target/roc-forge/std/main.roc"
            );
            let gitignore = fs::read_to_string(out.join(".gitignore"))
                .unwrap_or_else(|e| panic!("{kind} must emit .gitignore: {e}"));
            assert!(gitignore.contains("target/"), "{kind} .gitignore must ignore target/");

            // Thin `portico-web` portal scaffold checks
            if kind == "portal" {
                let cargo_toml = fs::read_to_string(out.join("Cargo.toml"))
                    .expect("portal must emit root Cargo.toml");
                assert!(
                    cargo_toml.contains("portico-web"),
                    "portal Cargo.toml must depend on portico-web"
                );
                let main_rs = fs::read_to_string(out.join("src/main.rs"))
                    .expect("portal must emit root src/main.rs");
                assert!(main_rs.contains("portico_web::PortalBuilder::new("));
                assert!(main_rs.contains("StarterPortalExtension"));
                assert!(main_rs.contains("PersonaExperienceMeta"));
                assert!(main_rs.contains("PersonaSectionSpec::WorkflowInbox"));
                assert!(main_rs.contains("home_path: \"/home\".to_owned()"));
                assert!(main_rs.contains(".with_static_dir("));
                assert!(main_rs.contains(".serve_from_env("));

                let brand_css = fs::read_to_string(out.join("static/styles/brand.css"))
                    .expect("portal must emit static/styles/brand.css");
                assert!(brand_css.contains("--brand-500:"));

                let test_data = fs::read_to_string(out.join("test-data/manifest.json"))
                    .expect("portal must emit test-data/manifest.json");
                assert!(test_data.contains("\"schemaVersion\": \"1.0\""));
                assert!(test_data.contains("\"id\": \"catalog_overview\""));
                assert!(test_data.contains("\"id\": \"persona_experiences\""));
                assert!(test_data.contains("\"id\": \"workflows\""));
                assert!(test_data.contains("\"id\": \"workflow_instances_starter_owner\""));

                assert!(out.join("test-data/persona-experiences.json").is_file());
                assert!(out.join("test-data/workflows.json").is_file());
                assert!(
                    out.join("test-data/workflow-instances/starter-owner.json")
                        .is_file()
                );

                let dockerfile = fs::read_to_string(out.join("Dockerfile"))
                    .expect("portal must emit Dockerfile");
                assert!(dockerfile.contains("FROM rust:1-slim-bookworm AS builder"));
                assert!(dockerfile.contains("FROM debian:bookworm-slim AS runtime"));
                assert!(dockerfile.contains("USER portico"));
                assert!(dockerfile.contains("HEALTHCHECK"));
                assert!(dockerfile.contains("/dev/tcp/127.0.0.1/${PORT:-3040}"));
                assert!(dockerfile.contains("GET /healthz HTTP/1.0"));
                assert!(dockerfile.contains("COPY slices /app/slices"));
                assert!(dockerfile.contains("COPY static /app/static"));
                assert!(dockerfile.contains("COPY test-data /app/test-data"));

                let readme = fs::read_to_string(out.join("README.md"))
                    .expect("portal must emit README.md");
                for cmd in [
                    "portico g slice",
                    "portico g persona",
                    "portico g workflow",
                    "portico sync",
                    "portico verify",
                    "portico doctor",
                    "docker build",
                ] {
                    assert!(readme.contains(cmd), "portal README.md missing `{cmd}`");
                }

                let portal_verify = verify_workspace(&out).expect("verify freshly scaffolded portal");
                assert!(portal_verify.is_ok(), "{portal_verify}");
                assert!(
                    portal_verify.workflows_verified >= 1,
                    "portal starter must verify >= 1 workflow definition: {portal_verify}"
                );
                assert!(
                    portal_verify.workflow_instances_verified >= 1,
                    "portal starter must verify >= 1 workflow seed instance: {portal_verify}"
                );

                assert!(!out.join("bff/Cargo.toml").exists());
                assert!(!out.join("bff/src/main.rs").exists());
                assert!(!out.join("shell/index.html").exists());
            }

            // Portal, slice, and widget scaffolds must include slice-local PorticoBus.roc + Elmish widget,
            // must NOT duplicate Js.roc/JsJson.roc/Ui.roc/ArrowBus.roc, and must declare [extern.ArrowBus].
            if matches!(kind, "portal" | "slice" | "widget") {
                let ui_dir = if kind == "portal" {
                    out.join("slices/catalog_overview/ui")
                } else {
                    out.join("ui")
                };
                assert!(ui_dir.join("PorticoBus.roc").is_file(), "{kind} must emit PorticoBus.roc");
                for legacy_stub in ["Js.roc", "JsJson.roc", "Ui.roc", "ArrowBus.roc"] {
                    assert!(
                        !ui_dir.join(legacy_stub).exists(),
                        "{kind} must NOT duplicate {legacy_stub} inside ui/"
                    );
                }

                let widget_file = if kind == "portal" {
                    ui_dir.join("PorticoCatalogOverviewCard.roc")
                } else if kind == "widget" {
                    ui_dir.join("AccessRequests.roc")
                } else {
                    ui_dir.join("PorticoAccessRequestsCard.roc")
                };
                let widget_src = fs::read_to_string(&widget_file)
                    .unwrap_or_else(|e| panic!("read widget {}: {e}", widget_file.display()));
                assert!(widget_src.contains("import web.Attr"), "{kind} widget must import web.Attr");
                assert!(widget_src.contains("import web.Html"), "{kind} widget must import web.Html");
                assert!(widget_src.contains("import web.JsJson"), "{kind} widget must import web.JsJson");
                assert!(widget_src.contains("import web.Ui"), "{kind} widget must import web.Ui");
                assert!(widget_src.contains("|>"), "{kind} widget must use |> pipelines");
                assert!(!widget_src.contains("var $"), "{kind} widget must contain zero var $ loops");

                let toml = fs::read_to_string(ui_dir.join("roc-forge.toml")).expect("read roc-forge.toml");
                assert!(!toml.contains("include ="), "{kind} roc-forge.toml must omit legacy stub include list");
                assert!(toml.contains("[extern.ArrowBus]"), "{kind} roc-forge.toml must declare [extern.ArrowBus]");
                assert!(toml.contains("from = \"@portico/arrow-bus\""));
            }
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn portico_generate_works_for_all_nine_subgenerators() {
        let dir = temp_test_dir("all-generators");
        let dir_str = dir.to_string_lossy().into_owned();

        let invocations: Vec<Vec<&str>> = vec![
            vec![
                "g",
                "slice",
                "billing-ops",
                "--standalone",
                "--lang",
                "rust",
                "--ui",
                "wa",
                "--transport",
                "grpc",
                "--resources",
                "postgres,valkey,kafka,qdrant",
                "--screen",
                "composable",
                "--nav-group",
                "Operate",
                "--roles",
                "data_owner,data_operations",
                "--agent-obo",
                "--zoomable",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "widget",
                "portico-invoice-grid",
                "--slice",
                "billing-ops",
                "--runtime",
                "scoped-wc",
                "--mount",
                "ag-grid",
                "--arrow-mode",
                "paged",
                "--zoomable",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "capability",
                "ApproveInvoice",
                "--slice",
                "billing-ops",
                "--kind",
                "cmd",
                "--roles",
                "data_owner",
                "--agent-obo",
                "--require-human-approval",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "rpc",
                "InvoiceLedger",
                "--slice",
                "billing-ops",
                "--protocol",
                "connect",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "migration",
                "add_audit_columns",
                "--slice",
                "billing-ops",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "kafka",
                "InvoiceSettled",
                "--slice",
                "billing-ops",
                "--consume",
                "--outbox",
                "--idempotency",
                "valkey",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "search",
                "Invoice",
                "--slice",
                "billing-ops",
                "--facets",
                "status,currency,desk",
                "--deep-link",
                "/operate/billing/{id}",
                "--drawer",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "role",
                "emea_desk",
                "--visual-accent",
                "creator",
                "--inherits",
                "data_consumer",
                "--dir",
                &dir_str,
            ],
            vec![
                "g",
                "deploy",
                "--target",
                "helm",
                "--mtls",
                "--otel",
                "--keda",
                "--strimzi",
                "--dir",
                &dir_str,
            ],
        ];

        for args in invocations {
            let cmd = parse_args(&argv(&args)).expect("parse generator");
            let out = run(cmd).expect("run generator");
            assert!(out.contains("APPLIED"));
        }

        // Verify generated files exist (and legacy per-slice stdlib stubs are NOT duplicated)
        assert!(dir.join("slices/billing_ops/portico-slice.json").is_file());
        assert!(dir.join("slices/billing_ops/service/mod.rs").is_file());
        assert!(dir.join("slices/billing_ops/ui/PorticoBus.roc").is_file());
        for legacy_stub in ["Js.roc", "JsJson.roc", "Ui.roc", "ArrowBus.roc"] {
            assert!(
                !dir.join("slices/billing_ops/ui").join(legacy_stub).exists(),
                "portico g slice/widget must NOT duplicate {legacy_stub} inside slice ui/"
            );
        }
        assert!(dir.join("slices/billing_ops/ui/PorticoInvoiceGrid.roc").is_file());
        let grid_src = fs::read_to_string(dir.join("slices/billing_ops/ui/PorticoInvoiceGrid.roc")).unwrap();
        assert!(grid_src.contains("import web.ArrowBus"));
        assert!(grid_src.contains("import web.Attr"));
        assert!(grid_src.contains("import web.Html"));
        assert!(grid_src.contains("import web.Ui"));
        assert!(grid_src.contains("|>"));
        assert!(!grid_src.contains("var $"));
        assert!(dir.join("slices/billing_ops/policies/approve_invoice.cedar").is_file());
        assert!(dir.join("slices/billing_ops/capabilities/ApproveInvoiceCap.roc").is_file());
        assert!(dir.join("slices/billing_ops/proto/invoice_ledger.v1.proto").is_file());
        assert!(dir.join("slices/billing_ops/migrations/0002_add_audit_columns.sql").is_file());
        assert!(dir.join("slices/billing_ops/schemas/invoice_settled.v1.proto").is_file());
        assert!(dir.join("slices/billing_ops/search/invoice_search.json").is_file());
        assert!(dir.join("policies/roles/emea_desk.json").is_file());
        assert!(dir.join("deploy/helm/Chart.yaml").is_file());

        let widget_toml =
            fs::read_to_string(dir.join("slices/billing_ops/ui/portico-invoice-grid.roc-forge.toml"))
                .unwrap();
        assert!(!widget_toml.contains("include ="));
        assert!(widget_toml.contains("[extern.ArrowBus]"));
        assert!(widget_toml.contains("from = \"@portico/arrow-bus\""));

        // Entire generated workspace passes `portico verify`!
        let verify_out = run(parse_args(&argv(&["verify", &dir_str])).unwrap())
            .expect("generated slice + capabilities + migrations must pass portico verify");
        assert!(verify_out.contains("[PASS]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_sync_regenerates_all_ops_and_importmap_artifacts() {
        let dir = temp_test_dir("sync");
        let dir_str = dir.to_string_lossy().into_owned();

        // Create a portal + a scoped-wc slice with all resources
        run(parse_args(&argv(&[
            "new",
            "risk-portal",
            "--kind",
            "portal",
            "--resources",
            "postgres,valkey,kafka,qdrant",
            "--out",
            &dir_str,
        ]))
        .unwrap())
        .expect("create portal");

        // Add a second slice with a scoped-wc widget
        let risk_dir = dir.join("slices/risk_v2");
        let risk_str = risk_dir.to_string_lossy().into_owned();
        run(parse_args(&argv(&[
            "new",
            "risk-v2",
            "--kind",
            "widget",
            "--runtime",
            "scoped-wc",
            "--out",
            &risk_str,
        ]))
        .unwrap())
        .expect("create scoped widget slice");

        // Run `portico sync`
        let sync_out = run(parse_args(&argv(&["sync", &dir_str])).unwrap()).expect("portico sync");
        assert!(sync_out.contains("deploy/k8s/network-policy.yaml"));
        assert!(sync_out.contains("deploy/strimzi/kafka-resources.yaml"));
        assert!(sync_out.contains("deploy/valkey-acl.conf"));
        assert!(sync_out.contains("docker-compose.dev.yml"));
        assert!(sync_out.contains("portal-importmap.json"));

        let importmap = fs::read_to_string(dir.join("portal-importmap.json")).unwrap();
        assert!(
            importmap.contains("\"@portico/arrow-bus\": \"/static/shared/portico-arrow-bus.js\""),
            "importmap must include @portico/arrow-bus -> /static/shared/portico-arrow-bus.js"
        );
        assert!(importmap.contains("\"/mfe/risk_v2/\""), "importmap must include scoped-wc scope");
        assert!(dir.join("main.roc").is_file());
        assert!(dir.join("slices/catalog_overview/ui/PorticoBus.roc").is_file());
        assert!(!dir.join("slices/catalog_overview/ui/ArrowBus.roc").exists());
        assert!(!dir.join("slices/catalog_overview/ui/Js.roc").exists());
        assert!(dir.join("slices/risk_v2/ui/PorticoBus.roc").is_file());
        assert!(!dir.join("slices/risk_v2/ui/ArrowBus.roc").exists());
        assert!(!dir.join("slices/risk_v2/ui/Js.roc").exists());
        let portal_slice_toml =
            fs::read_to_string(dir.join("slices/catalog_overview/ui/roc-forge.toml")).unwrap();
        assert!(portal_slice_toml.contains("[extern.ArrowBus]"));
        let widget_toml = fs::read_to_string(dir.join("slices/risk_v2/ui/roc-forge.toml")).unwrap();
        assert!(widget_toml.contains("[extern.ArrowBus]"));
        let valkey = fs::read_to_string(dir.join("deploy/valkey-acl.conf")).unwrap();
        assert!(valkey.contains("~portico:s:catalog_overview:*"));
        let compose = fs::read_to_string(dir.join("docker-compose.dev.yml")).unwrap();
        assert!(compose.contains("postgres:17-alpine"));
        assert!(compose.contains("valkey/valkey:8-alpine"));
        assert!(compose.contains("redpanda"));
        assert!(compose.contains("qdrant"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_verify_catches_cross_slice_sql_cedar_namespace_and_widget_drift() {
        let dir = temp_test_dir("verify-failures");
        let dir_str = dir.to_string_lossy().into_owned();

        run(parse_args(&argv(&[
            "new",
            "access-requests",
            "--kind",
            "slice",
            "--resources",
            "postgres,valkey,kafka",
            "--agent-obo",
            "--out",
            &dir_str,
        ]))
        .unwrap())
        .expect("create clean slice");

        // Clean slice passes first
        assert!(run(parse_args(&argv(&["verify", &dir_str])).unwrap()).is_ok());

        // 1. Inject cross-slice SQL reference
        fs::write(
            dir.join("migrations/0002_bad_join.sql"),
            "SELECT * FROM slice_access_requests.items JOIN slice_trading_desk.trades ON true;\n",
        )
        .unwrap();
        let err_sql = run(parse_args(&argv(&["verify", &dir_str])).unwrap())
            .expect_err("must fail on cross-slice SQL");
        assert!(err_sql.to_string().contains("slice_trading_desk"));

        // Fix SQL and test Cedar namespace violation
        fs::remove_file(dir.join("migrations/0002_bad_join.sql")).unwrap();
        fs::write(
            dir.join("policies/bad_cross_ns.cedar"),
            "@id(\"bad-cross\")\npermit(principal in Role::\"data_owner\", action == Action::\"QueryPaged\", resource)\nwhen { resource.namespace == \"trading_desk\" };\n",
        )
        .unwrap();
        let err_cedar = run(parse_args(&argv(&["verify", &dir_str])).unwrap())
            .expect_err("must fail on Cedar namespace violation");
        assert!(err_cedar.to_string().contains("trading_desk"));

        // Fix Cedar and test roc-forge.toml widget tag mismatch
        fs::remove_file(dir.join("policies/bad_cross_ns.cedar")).unwrap();
        fs::write(
            dir.join("ui/roc-forge.toml"),
            "[emit]\nformat = \"js+dts\"\n\n[component.portico-wrong-widget]\nmodule = \"Wrong\"\ndom = \"shadow\"\n",
        )
        .unwrap();
        let err_widget = run(parse_args(&argv(&["verify", &dir_str])).unwrap())
            .expect_err("must fail on roc-forge.toml widget tag drift");
        assert!(err_widget.to_string().contains("roc-forge parity"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_generate_polyglot_render_slot_slices_for_node_ts_and_python_pass_verify() {
        let dir = temp_test_dir("polyglot-render-slots");
        let dir_str = dir.to_string_lossy().into_owned();

        // 1. TypeScript / Node.js HTMX/Datastar render-slot slice
        run(parse_args(&argv(&[
            "g",
            "slice",
            "order-blotter",
            "--lang=ts",
            "--zoomable",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate TypeScript Node render-slot slice");

        let ts_slice = dir.join("slices/order_blotter");
        assert!(ts_slice.join("service/server.ts").is_file());
        assert!(ts_slice.join("service/server.test.ts").is_file());
        assert!(!ts_slice.join("ui/roc-forge.toml").exists());
        let ts_manifest = fs::read_to_string(ts_slice.join("portico-slice.json")).unwrap();
        assert!(ts_manifest.contains("\"implementation\": \"node\""));
        assert!(ts_manifest.contains("\"runtime\": \"render-slot\""));
        assert!(ts_manifest.contains("\"tag\": \"portico-render-slot\""));
        assert!(ts_manifest.contains("\"/mfe/order_blotter/fragment\""));

        // 2. Python 3 HTMX/Datastar render-slot slice
        run(parse_args(&argv(&[
            "g",
            "slice",
            "desk-notes",
            "--lang=python",
            "--zoomable",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate Python render-slot slice");

        let py_slice = dir.join("slices/desk_notes");
        assert!(py_slice.join("service/server.py").is_file());
        assert!(!py_slice.join("ui/roc-forge.toml").exists());
        let py_manifest = fs::read_to_string(py_slice.join("portico-slice.json")).unwrap();
        assert!(py_manifest.contains("\"implementation\": \"python\""));
        assert!(py_manifest.contains("\"runtime\": \"render-slot\""));
        assert!(py_manifest.contains("\"tag\": \"portico-render-slot\""));

        // Both generated slices must pass `portico verify` with 0 violations!
        let verify_out = run(parse_args(&argv(&["verify", &dir_str])).unwrap())
            .expect("polyglot render-slot slices must pass portico verify");
        assert!(verify_out.contains("2 slice(s), 0 violation(s)"));

        // 3. Standalone `portico new --kind=slice --lang=ts` produces a runnable TS repo passing `portico verify`
        let new_ts_dir = dir.join("standalone-ts-slice");
        let new_ts_str = new_ts_dir.to_string_lossy().into_owned();
        run(parse_args(&argv(&[
            "new",
            "pulse-demo",
            "--kind=slice",
            "--lang=ts",
            "--zoomable",
            "--out",
            &new_ts_str,
        ]))
        .unwrap())
        .expect("portico new --kind=slice --lang=ts");
        assert!(new_ts_dir.join("service/server.ts").is_file());
        assert!(new_ts_dir.join("service/server.test.ts").is_file());
        assert!(!new_ts_dir.join("main.roc").exists());
        let dockerfile = fs::read_to_string(new_ts_dir.join("Dockerfile")).unwrap();
        assert!(dockerfile.contains("service/server.ts"));
        let new_verify = run(parse_args(&argv(&["verify", &new_ts_str])).unwrap())
            .expect("standalone TS render-slot slice must pass portico verify");
        assert!(new_verify.contains("1 slice(s), 0 violation(s)"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_doctor_parses_flags_and_reports_toolchain_plus_workspace_health() {
        let cmd = parse_args(&argv(&["doctor", "examples/portico-portal", "--live"]))
            .expect("parse doctor --live");
        assert_eq!(
            cmd,
            CliCommand::Doctor {
                dir: PathBuf::from("examples/portico-portal"),
                live: true,
            }
        );

        let dir = temp_test_dir("portico_doctor_e2e");
        let dir_str = dir.to_string_lossy().into_owned();
        run(parse_args(&argv(&[
            "g",
            "slice",
            "risk-alerts",
            "--lang=ts",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate slice for doctor");

        let report = run(parse_args(&argv(&["doctor", &dir_str])).unwrap())
            .expect("portico doctor passes on generated workspace");
        assert!(report.contains("portico doctor [PASS]"), "{report}");
        assert!(report.contains("Toolchain:"), "{report}");
        assert!(report.contains("cargo"), "{report}");
        assert!(report.contains("1 slice(s), 0 violation(s)"), "{report}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_help_documents_workflow_and_persona_subgenerators() {
        for cmd_args in [
            vec!["--help"],
            vec!["g", "--help"],
            vec!["g", "workflow", "--help"],
            vec!["g", "persona", "--help"],
        ] {
            let cmd = parse_args(&argv(&cmd_args)).expect("parse help");
            assert_eq!(cmd, CliCommand::Help);
            let out = run(cmd).expect("render help");
            assert!(out.contains("workflow <name>"), "help missing workflow: {out}");
            assert!(out.contains("persona <role>"), "help missing persona: {out}");
            assert!(out.contains("--pattern=approval|parallel|escalation"));
            assert!(out.contains("--scope=enterprise|domain|subdomain|portfolio"));
        }
    }

    #[test]
    fn portico_g_workflow_generates_all_three_patterns_merges_and_passes_verify() {
        use portico_core::json::JsonValue;
        use portico_core::{
            AssigneeTarget, ExpirationAction, JoinPolicy, PredicateExpr, ServiceActionSpec,
            SodPolicy, ValidatedWorkflowDef, WorkflowNode,
        };

        let dir = temp_test_dir("g-workflow-all");
        let dir_str = dir.to_string_lossy().into_owned();

        // Scaffold a starter portal workspace (creates starter slice `catalog_overview`
        // plus starter workflow `catalog_access_approval` & `workflow-instances/starter-owner.json`).
        run(parse_args(&argv(&[
            "new",
            "acme-portal",
            "--kind=portal",
            "--out",
            &dir_str,
        ]))
        .unwrap())
        .expect("scaffold portal");

        let starter_verify = verify_workspace(&dir).expect("verify starter portal");
        assert!(starter_verify.is_ok(), "{starter_verify}");
        assert_eq!(starter_verify.workflows_verified, 1);
        assert_eq!(starter_verify.workflow_instances_verified, 1);

        let before_dry_workflows = fs::read_to_string(dir.join("test-data/workflows.json"))
            .expect("portal creates starter test-data/workflows.json");

        // 1. `--dry-run` writes zero files and leaves starter `test-data/workflows.json` unchanged.
        let dry_out = run(parse_args(&argv(&[
            "g",
            "workflow",
            "dry_check_flow",
            "--pattern=approval",
            "--dir",
            &dir_str,
            "--dry-run",
        ]))
        .unwrap())
        .expect("dry-run workflow");
        assert!(dry_out.contains("DRY-RUN"), "{dry_out}");
        let after_dry_workflows = fs::read_to_string(dir.join("test-data/workflows.json"))
            .expect("read starter test-data/workflows.json");
        assert_eq!(
            before_dry_workflows, after_dry_workflows,
            "dry-run must not modify test-data/workflows.json"
        );
        assert!(
            !after_dry_workflows.contains("dry_check_flow"),
            "dry-run must not inject dry_check_flow"
        );
        assert!(
            !dir.join("workflows/dry_check_flow.workflow.json").exists(),
            "dry-run must not create standalone workflow file"
        );

        // 2. Generate all 3 workflow patterns: default (`approval`), `parallel`, `escalation`.
        // Default slice should discover `catalog_overview` from the portal workspace.
        run(parse_args(&argv(&[
            "g",
            "workflow",
            "access_signoff",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate approval workflow");

        run(parse_args(&argv(&[
            "g",
            "workflow",
            "release_gate",
            "--pattern=parallel",
            "--slice=catalog_overview",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate parallel workflow");

        run(parse_args(&argv(&[
            "g",
            "workflow",
            "dq_triage",
            "--pattern=escalation",
            "--slice=governance",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate escalation workflow");

        // 3. Duplicate `def_id` without `--force` returns an actionable error.
        let dup_err = run(parse_args(&argv(&[
            "g",
            "workflow",
            "access_signoff",
            "--pattern=parallel",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect_err("duplicate workflow without --force must fail");
        let dup_msg = dup_err.to_string();
        assert!(dup_msg.contains("access_signoff"), "{dup_msg}");
        assert!(dup_msg.contains("--force"), "{dup_msg}");

        // 4. `verify_workspace` reports `workflows_verified == 4` (1 starter + 3 generated)
        //    and `workflow_instances_verified == 4` (1 externalized starter + 3 inline seeds)!
        let report = verify_workspace(&dir).expect("verify workspace");
        assert!(report.is_ok(), "verify must pass with 0 violations:\n{report}");
        assert_eq!(report.workflows_verified, 4);
        assert_eq!(report.workflow_instances_verified, 4);
        assert_eq!(report.total_violations(), 0);

        // 5. Inspect parsed AST invariants for each generated pattern.
        let raw_catalog = fs::read_to_string(dir.join("test-data/workflows.json")).unwrap();
        let catalog = JsonValue::parse(&raw_catalog).expect("valid workflows.json");
        let defs = catalog
            .as_object()
            .and_then(|o| o.get("definitions"))
            .and_then(JsonValue::as_array)
            .expect("definitions array");
        assert_eq!(defs.len(), 4);
        let seeds = catalog
            .as_object()
            .and_then(|o| o.get("seed_instances"))
            .and_then(JsonValue::as_array)
            .expect("seed_instances array");
        assert_eq!(seeds.len(), 3);

        let parse_entry = |entry: &JsonValue| -> ValidatedWorkflowDef {
            let obj = entry.as_object().unwrap();
            ValidatedWorkflowDef::from_json_str(
                &obj.get("definition").unwrap().to_compact_string(),
                &obj.get("form_schemas").unwrap().to_compact_string(),
            )
            .expect("entry validates via ValidatedWorkflowDef::from_json_str")
        };

        let wf_starter = parse_entry(&defs[0]);
        assert_eq!(wf_starter.id().as_str(), "catalog_access_approval");
        assert_eq!(wf_starter.owner_slice().as_str(), "catalog_overview");

        let wf_approval = parse_entry(&defs[1]);
        assert_eq!(wf_approval.id().as_str(), "access_signoff");
        assert_eq!(wf_approval.owner_slice().as_str(), "catalog_overview");
        assert!(wf_approval.nodes().any(|n| matches!(
            n,
            WorkflowNode::Approval { sod: SodPolicy::NotInitiator, sla: Some(_), .. }
        )));
        assert!(wf_approval.nodes().any(|n| matches!(
            n,
            WorkflowNode::Acknowledgement { attestation_form_id: Some(_), .. }
        )));
        assert!(wf_approval.nodes().any(|n| matches!(
            n,
            WorkflowNode::ServiceTask { action: ServiceActionSpec::EmitOutboxEvent { .. }, .. }
        )));

        let wf_parallel = parse_entry(&defs[2]);
        assert_eq!(wf_parallel.id().as_str(), "release_gate");
        assert!(wf_parallel.nodes().any(|n| matches!(
            n,
            WorkflowNode::ParallelFork {
                branches,
                join_policy: JoinPolicy::WaitAll,
                ..
            } if branches.len() == 2
        )));

        let wf_escalation = parse_entry(&defs[3]);
        assert_eq!(wf_escalation.id().as_str(), "dq_triage");
        assert_eq!(wf_escalation.owner_slice().as_str(), "governance");
        assert!(wf_escalation.nodes().any(|n| matches!(
            n,
            WorkflowNode::HumanTask { sla: Some(sla), .. }
                if sla.escalations.len() == 1
                    && sla.escalations[0].after_secs.get() == 7_200
                    && matches!(&sla.escalations[0].escalate_to, AssigneeTarget::Role(r) if r.as_str() == "data_owner")
                    && sla.expire_after_secs.map(std::num::NonZeroU64::get) == Some(86_400)
                    && sla.on_expire == ExpirationAction::AutoReject
        )));
        assert!(wf_escalation.nodes().any(|n| matches!(
            n,
            WorkflowNode::ExclusiveBranch { branches, .. }
                if branches.iter().any(|b| matches!(
                    &b.condition,
                    PredicateExpr::Eq { path, expected }
                        if path.as_str() == "triage.route_to" && expected == "sme"
                ))
        )));

        // 6. `--force` overwrites existing definition in place without duplicating it.
        run(parse_args(&argv(&[
            "g",
            "workflow",
            "access_signoff",
            "--pattern=escalation",
            "--force",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("force overwrite workflow");
        let after_force = verify_workspace(&dir).expect("verify after --force");
        assert!(after_force.is_ok());
        assert_eq!(after_force.workflows_verified, 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_g_persona_creates_merges_validates_scopes_and_honors_dry_run() {
        use portico_core::json::JsonValue;

        let dir = temp_test_dir("g-persona");
        let dir_str = dir.to_string_lossy().into_owned();

        // 1. `--dry-run` writes zero files.
        let dry = run(parse_args(&argv(&[
            "g",
            "persona",
            "data_steward",
            "--scope=subdomain",
            "--domain=Finance",
            "--sub-domain=Treasury",
            "--dir",
            &dir_str,
            "--dry-run",
        ]))
        .unwrap())
        .expect("dry-run persona");
        assert!(dry.contains("DRY-RUN"), "{dry}");
        assert!(
            !dir.join("test-data/persona-experiences.json").exists(),
            "dry-run must not write persona-experiences.json"
        );

        // 2. Real run creates `test-data/persona-experiences.json`.
        run(parse_args(&argv(&[
            "g",
            "persona",
            "data_steward",
            "--scope=subdomain",
            "--domain=Finance",
            "--sub-domain=Treasury",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("create data_steward persona");

        // 3. Merge additional personas (enterprise, domain, portfolio, custom role) without clobbering.
        run(parse_args(&argv(&[
            "g",
            "persona",
            "data_owner",
            "--scope=domain",
            "--domain=Finance",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("merge data_owner persona");

        run(parse_args(&argv(&[
            "g",
            "persona",
            "product_creator",
            "--scope=portfolio",
            "--domain=Core Platform",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("merge product_creator persona");

        run(parse_args(&argv(&[
            "g",
            "persona",
            "risk_auditor",
            "--scope=enterprise",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("merge custom risk_auditor persona");

        // 4. Duplicate persona without `--force` returns actionable error.
        let dup = run(parse_args(&argv(&[
            "g",
            "persona",
            "data_steward",
            "--scope=enterprise",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect_err("duplicate persona without --force must fail");
        assert!(dup.to_string().contains("data_steward"));
        assert!(dup.to_string().contains("--force"));

        // 5. Inspect merged JSON structure and exact DomainScope round-trip!
        let raw = fs::read_to_string(dir.join("test-data/persona-experiences.json")).unwrap();
        let root = JsonValue::parse(&raw).expect("valid persona-experiences.json");
        let personas = root
            .as_object()
            .and_then(|o| o.get("personas"))
            .and_then(JsonValue::as_object)
            .expect("personas object");
        assert_eq!(personas.len(), 4);

        let steward = personas.get("data_steward").unwrap().as_object().unwrap();
        let steward_scope =
            DomainScope::from_json_str(&steward.get("scope").unwrap().to_compact_string())
                .expect("valid DomainScope");
        assert_eq!(
            steward_scope,
            DomainScope::SubDomain {
                domain: "Finance".to_owned(),
                sub_domain: "Treasury".to_owned(),
            }
        );
        assert_eq!(
            steward
                .get("kpis")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(4)
        );
        assert!(
            !steward
                .get("sections")
                .and_then(JsonValue::as_array)
                .unwrap()
                .is_empty()
        );

        let auditor = personas.get("risk_auditor").unwrap().as_object().unwrap();
        assert_eq!(
            DomainScope::from_json_str(&auditor.get("scope").unwrap().to_compact_string())
                .unwrap(),
            DomainScope::Enterprise
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn collect_all_files(root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                collect_all_files(&path, out);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }

    #[test]
    fn portico_new_portal_includes_roc_js_copilot_wiring_and_zero_caspian_trading_strings() {
        let dir = temp_test_dir("portal-copilot-clean");
        let dir_str = dir.to_string_lossy().into_owned();

        run(parse_args(&argv(&[
            "new",
            "my-portal",
            "--kind",
            "portal",
            "--out",
            &dir_str,
        ]))
        .unwrap())
        .expect("scaffold portal");

        // 1. Portal root `main.roc` & `roc-forge.toml` exist and are ready to compile widgets.
        let main_roc = fs::read_to_string(dir.join("main.roc")).expect("read main.roc");
        assert!(main_roc.contains("package [] {"));
        assert!(main_roc.contains("web: \"./target/roc-forge/std/main.roc\""));

        let root_toml = fs::read_to_string(dir.join("roc-forge.toml")).expect("read roc-forge.toml");
        assert!(root_toml.contains("out_dir = \"static/gen\""));
        assert!(root_toml.contains("[extern.PorticoPortal]"));
        assert!(root_toml.contains("[extern.ArrowBus]"));
        assert!(root_toml.contains("[component.portico-catalog-overview-card]"));

        // 2. Copilot endpoints + starter OBO MCP wiring are exposed & documented.
        let readme = fs::read_to_string(dir.join("README.md")).expect("read README.md");
        assert!(readme.contains("POST /api/copilot/chat"));
        assert!(readme.contains("POST /api/copilot/chat/stream"));
        assert!(readme.contains("GET /api/copilot/history"));
        assert!(readme.contains("DELETE /api/copilot/history"));
        assert!(readme.contains("portico g widget"));

        let main_rs = fs::read_to_string(dir.join("src/main.rs")).expect("read src/main.rs");
        assert!(main_rs.contains("POST /api/copilot/chat"));
        assert!(main_rs.contains("default_obo_delegation_id"));

        let manifest_raw =
            fs::read_to_string(dir.join("slices/catalog_overview/portico-slice.json"))
                .expect("read starter manifest");
        let manifest = CapabilityManifest::from_json(&manifest_raw).expect("valid manifest");
        assert!(manifest.security.agent_policy.allow_obo);
        assert_eq!(
            manifest.widgets[0].entry,
            "/static/gen/PorticoCatalogOverviewCard.js"
        );

        // 3. ZERO Caspian or trading strings anywhere in the generated portal scaffold!
        let mut all_files = Vec::new();
        collect_all_files(&dir, &mut all_files);
        assert!(!all_files.is_empty());
        let forbidden_terms = [
            "caspian",
            "nasdaq",
            "trading",
            "trades",
            "aapl",
            "msft",
            "orderbook",
            "desk-a",
        ];
        for file_path in &all_files {
            let content = fs::read_to_string(file_path).expect("read scaffold file");
            let lower = content.to_ascii_lowercase();
            for term in forbidden_terms {
                assert!(
                    !lower.contains(term),
                    "generated portal file '{}' must not contain '{term}'",
                    file_path.display()
                );
            }
        }

        // 4. `portico verify` passes cleanly with 0 violations.
        let report = verify_workspace(&dir).expect("verify portal");
        assert!(report.is_ok(), "{report}");
        assert_eq!(report.total_violations(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portico_g_widget_roc_wc_generates_elmish_source_updates_configs_and_passes_verify() {
        let dir = temp_test_dir("g-widget-roc-wc");
        let dir_str = dir.to_string_lossy().into_owned();

        run(parse_args(&argv(&[
            "new",
            "my-portal",
            "--kind",
            "portal",
            "--out",
            &dir_str,
        ]))
        .unwrap())
        .expect("scaffold portal");

        let before_toml = fs::read_to_string(dir.join("roc-forge.toml")).unwrap();
        let before_manifest =
            fs::read_to_string(dir.join("slices/catalog_overview/portico-slice.json")).unwrap();

        // 1. `--dry-run` writes zero files and leaves configs intact.
        let dry_out = run(parse_args(&argv(&[
            "g",
            "widget",
            "portico-kpi-pulse",
            "--slice=catalog_overview",
            "--runtime=roc-wc",
            "--dir",
            &dir_str,
            "--dry-run",
        ]))
        .unwrap())
        .expect("dry-run widget");
        assert!(dry_out.contains("DRY-RUN"), "{dry_out}");
        assert!(!dir.join("slices/catalog_overview/ui/PorticoKpiPulse.roc").exists());
        assert_eq!(fs::read_to_string(dir.join("roc-forge.toml")).unwrap(), before_toml);
        assert_eq!(
            fs::read_to_string(dir.join("slices/catalog_overview/portico-slice.json")).unwrap(),
            before_manifest
        );

        // 2. Real run generates pure-Roc Elmish component + registers in roc-forge.toml & portico-slice.json.
        let applied = run(parse_args(&argv(&[
            "g",
            "widget",
            "portico-kpi-pulse",
            "--slice=catalog_overview",
            "--runtime=roc-wc",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate roc-wc widget");
        assert!(applied.contains("APPLIED"), "{applied}");

        let roc_src =
            fs::read_to_string(dir.join("slices/catalog_overview/ui/PorticoKpiPulse.roc")).unwrap();
        assert!(roc_src.contains("import web.Attr"));
        assert!(roc_src.contains("import web.Html"));
        assert!(roc_src.contains("import web.Ui"));
        assert!(roc_src.contains("PorticoKpiPulse :: {}."));
        assert!(roc_src.contains("Attr.role(\"region\")"));
        assert!(roc_src.contains("Attr.aria_label(\"Portico Kpi Pulse\")"));
        assert!(roc_src.contains("expect {"));

        let root_toml = fs::read_to_string(dir.join("roc-forge.toml")).unwrap();
        assert!(root_toml.contains("[component.portico-catalog-overview-card]"));
        assert!(root_toml.contains("[component.portico-kpi-pulse]"));
        assert!(root_toml.contains("module = \"PorticoKpiPulse\""));

        let slice_toml =
            fs::read_to_string(dir.join("slices/catalog_overview/ui/roc-forge.toml")).unwrap();
        assert!(slice_toml.contains("[component.portico-catalog-overview-card]"));
        assert!(slice_toml.contains("[component.portico-kpi-pulse]"));

        let manifest_raw =
            fs::read_to_string(dir.join("slices/catalog_overview/portico-slice.json")).unwrap();
        let manifest = CapabilityManifest::from_json(&manifest_raw).expect("valid JSON");
        assert_eq!(manifest.widgets.len(), 2);
        let kpi = manifest
            .widgets
            .iter()
            .find(|w| w.tag.as_str() == "portico-kpi-pulse")
            .expect("portico-kpi-pulse registered in manifest");
        assert_eq!(kpi.runtime, WidgetRuntime::RocWc);
        assert_eq!(kpi.entry, "/static/gen/PorticoKpiPulse.js");

        // 3. Default `--runtime` (omitted) defaults to `roc-wc` and auto-discovers slice when `--slice` omitted.
        run(parse_args(&argv(&[
            "g",
            "widget",
            "portico-sla-badge",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate default runtime widget with auto-discovered slice");
        let after_auto = CapabilityManifest::from_json(
            &fs::read_to_string(dir.join("slices/catalog_overview/portico-slice.json")).unwrap(),
        )
        .unwrap();
        let sla = after_auto
            .widgets
            .iter()
            .find(|w| w.tag.as_str() == "portico-sla-badge")
            .expect("portico-sla-badge registered");
        assert_eq!(sla.runtime, WidgetRuntime::RocWc);
        assert_eq!(sla.entry, "/static/gen/PorticoSlaBadge.js");

        // 4. `--runtime=iframe` creates iframe bridge HTML and passes `portico verify`.
        run(parse_args(&argv(&[
            "g",
            "widget",
            "portico-legacy-panel",
            "--slice=catalog_overview",
            "--runtime=iframe",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("generate iframe widget");
        assert!(
            dir.join("slices/catalog_overview/ui/portico-legacy-panel-iframe.html")
                .is_file()
        );

        // 5. Duplicate widget tag without `--force` fails cleanly, and `--force` replaces in-place.
        let dup_err = run(parse_args(&argv(&[
            "g",
            "widget",
            "portico-kpi-pulse",
            "--slice=catalog_overview",
            "--runtime=roc-wc",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect_err("duplicate widget without --force must fail");
        assert!(dup_err.to_string().contains("--force"));

        run(parse_args(&argv(&[
            "g",
            "widget",
            "portico-kpi-pulse",
            "--slice=catalog_overview",
            "--runtime=roc-wc",
            "--force",
            "--dir",
            &dir_str,
        ]))
        .unwrap())
        .expect("force regenerate widget");

        // 6. `portico verify` validates all registered widgets and passes with 0 violations!
        let report = verify_workspace(&dir).expect("verify workspace with generated widgets");
        assert!(report.is_ok(), "{report}");
        assert_eq!(report.total_violations(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

}
