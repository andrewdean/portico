//! End-to-end integration tests invoking the compiled `portico` binary.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn portico_bin() -> &'static str {
    env!("CARGO_BIN_EXE_portico")
}

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "portico-bin-int-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn binary_new_sync_verify_roundtrip_and_exit_codes() {
    let dir = fresh_temp_dir("roundtrip");
    let dir_str = dir.to_string_lossy().into_owned();

    // 1. `portico new` creates a full vertical slice
    let out = Command::new(portico_bin())
        .args([
            "new",
            "access-requests",
            "--kind",
            "slice",
            "--lang",
            "roc",
            "--resources",
            "postgres,valkey,kafka,qdrant",
            "--agent-obo",
            "--zoomable",
            "--deploy",
            "k8s,mtls,strimzi,otel,keda",
            "--out",
            &dir_str,
        ])
        .output()
        .expect("run portico new");
    assert!(
        out.status.success(),
        "portico new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 1b. Root `main.roc` + `.gitignore` are emitted, per-slice stdlib stubs are NOT duplicated,
    //     and generated Elm/Elmish widget uses `web.Html` / `web.Attr` / `web.Ui` with `|>` pipelines.
    let main_roc = fs::read_to_string(dir.join("main.roc")).expect("read root main.roc");
    assert!(main_roc.contains("web: \"./target/roc-forge/std/main.roc\""));
    let gitignore = fs::read_to_string(dir.join(".gitignore")).expect("read .gitignore");
    assert!(gitignore.contains("target/"));
    assert!(dir.join("ui/PorticoBus.roc").is_file());
    for legacy_stub in ["Js.roc", "JsJson.roc", "Ui.roc", "ArrowBus.roc"] {
        assert!(
            !dir.join("ui").join(legacy_stub).exists(),
            "slice ui/ must not duplicate {legacy_stub}"
        );
    }
    let widget_src =
        fs::read_to_string(dir.join("ui/PorticoAccessRequestsCard.roc")).expect("read widget roc");
    assert!(widget_src.contains("import web.Attr"));
    assert!(widget_src.contains("import web.Html"));
    assert!(widget_src.contains("import web.Ui"));
    assert!(widget_src.contains("Html.VNode"));
    assert!(widget_src.contains("|>"));
    assert!(!widget_src.contains("var $"));
    let roc_js_toml = fs::read_to_string(dir.join("ui/roc-forge.toml")).expect("read roc-forge.toml");
    assert!(!roc_js_toml.contains("include ="));
    assert!(roc_js_toml.contains("[extern.ArrowBus]"));

    // 2. Re-running without `--force` skips existing files cleanly
    let skip_out = Command::new(portico_bin())
        .args([
            "new",
            "access-requests",
            "--kind",
            "slice",
            "--out",
            &dir_str,
        ])
        .output()
        .expect("run portico new second time");
    assert!(skip_out.status.success());
    let skip_stdout = String::from_utf8_lossy(&skip_out.stdout);
    assert!(skip_stdout.contains("[             skip]"));

    // 3. `portico sync --dry-run` succeeds and previews derived artifacts
    let sync_dry = Command::new(portico_bin())
        .args(["sync", &dir_str, "--dry-run"])
        .output()
        .expect("run portico sync --dry-run");
    assert!(sync_dry.status.success());
    assert!(String::from_utf8_lossy(&sync_dry.stdout).contains("DRY-RUN"));

    // 4. `portico sync` regenerates derived artifacts
    let sync = Command::new(portico_bin())
        .args(["sync", &dir_str])
        .output()
        .expect("run portico sync");
    assert!(
        sync.status.success(),
        "portico sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    assert!(dir.join("deploy/k8s/network-policy.yaml").is_file());
    assert!(dir.join("deploy/strimzi/kafka-resources.yaml").is_file());
    assert!(dir.join("deploy/valkey-acl.conf").is_file());
    assert!(dir.join("docker-compose.dev.yml").is_file());
    assert!(dir.join("portal-importmap.json").is_file());

    // 5. `portico verify` exits 0 on valid slice
    let verify_ok = Command::new(portico_bin())
        .args(["verify", &dir_str])
        .output()
        .expect("run portico verify");
    assert!(
        verify_ok.status.success(),
        "portico verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_ok.stdout).contains("[PASS]"));

    // 6. Intentional cross-slice SQL violation causes `portico verify` to exit non-zero
    fs::write(
        dir.join("migrations/0009_violation.sql"),
        "SELECT * FROM slice_other_team.secrets;\n",
    )
    .unwrap();
    let verify_fail = Command::new(portico_bin())
        .args(["verify", &dir_str])
        .output()
        .expect("run portico verify on violation");
    assert!(
        !verify_fail.status.success(),
        "portico verify must exit non-zero on cross-slice SQL"
    );
    let fail_stderr = String::from_utf8_lossy(&verify_fail.stderr);
    assert!(fail_stderr.contains("[FAIL]"));
    assert!(fail_stderr.contains("slice_other_team"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_rejects_invalid_cli_arguments_with_nonzero_exit() {
    let out = Command::new(portico_bin())
        .args(["new", "bad", "--kind", "nonexistent"])
        .output()
        .expect("run portico with bad kind");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid --kind"));
}

#[test]
fn binary_g_workflow_all_patterns_and_g_persona_end_to_end() {
    let dir = fresh_temp_dir("workflow-persona-e2e");
    let dir_str = dir.to_string_lossy().into_owned();

    // 1. Scaffold a portal workspace so `portico verify` validates slices, starter workflow,
    //    and externalized starter workflow instances immediately out of the box.
    let new_portal = Command::new(portico_bin())
        .args(["new", "finance-portal", "--kind", "portal", "--out", &dir_str])
        .output()
        .expect("run portico new portal");
    assert!(
        new_portal.status.success(),
        "portico new portal failed: {}",
        String::from_utf8_lossy(&new_portal.stderr)
    );
    assert!(dir.join("Dockerfile").is_file());
    assert!(dir.join("test-data/manifest.json").is_file());
    assert!(dir.join("test-data/persona-experiences.json").is_file());
    assert!(dir.join("test-data/workflows.json").is_file());
    assert!(dir.join("test-data/workflow-instances/starter-owner.json").is_file());

    let starter_verify = Command::new(portico_bin())
        .args(["verify", &dir_str])
        .output()
        .expect("run portico verify on fresh portal");
    assert!(
        starter_verify.status.success(),
        "fresh portal portico verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&starter_verify.stdout),
        String::from_utf8_lossy(&starter_verify.stderr)
    );
    let starter_stdout = String::from_utf8_lossy(&starter_verify.stdout);
    assert!(starter_stdout.contains("[PASS]"), "{starter_stdout}");
    assert!(
        starter_stdout.contains("Workflows verified: 1 definition(s)"),
        "{starter_stdout}"
    );
    assert!(
        starter_stdout.contains("Workflow seed instances verified: 1 instance(s)"),
        "{starter_stdout}"
    );

    let starter_workflows_before = fs::read_to_string(dir.join("test-data/workflows.json"))
        .expect("read starter workflows.json");
    let starter_personas_before = fs::read_to_string(dir.join("test-data/persona-experiences.json"))
        .expect("read starter persona-experiences.json");

    // 2. `--dry-run` for workflow and persona writes zero files and leaves starter catalogs intact.
    let dry_wf = Command::new(portico_bin())
        .args([
            "g",
            "workflow",
            "preview_only",
            "--pattern=approval",
            "--dir",
            &dir_str,
            "--dry-run",
        ])
        .output()
        .expect("run portico g workflow --dry-run");
    assert!(dry_wf.status.success());
    assert!(String::from_utf8_lossy(&dry_wf.stdout).contains("DRY-RUN"));
    assert_eq!(
        fs::read_to_string(dir.join("test-data/workflows.json")).unwrap(),
        starter_workflows_before
    );
    assert!(!dir.join("workflows/preview_only.workflow.json").exists());

    let dry_persona = Command::new(portico_bin())
        .args([
            "g",
            "persona",
            "data_steward",
            "--scope=subdomain",
            "--domain=Finance",
            "--sub-domain=Treasury",
            "--dir",
            &dir_str,
            "--dry-run",
        ])
        .output()
        .expect("run portico g persona --dry-run");
    assert!(dry_persona.status.success());
    assert!(String::from_utf8_lossy(&dry_persona.stdout).contains("DRY-RUN"));
    assert_eq!(
        fs::read_to_string(dir.join("test-data/persona-experiences.json")).unwrap(),
        starter_personas_before
    );

    // 3. Generate all 3 workflow patterns (`approval`, `parallel`, `escalation`).
    for args in [
        vec!["g", "workflow", "treasury_access", "--pattern=approval", "--dir", &dir_str],
        vec!["g", "workflow", "model_release", "--pattern=parallel", "--dir", &dir_str],
        vec!["g", "workflow", "dq_breach", "--pattern=escalation", "--dir", &dir_str],
    ] {
        let out = Command::new(portico_bin())
            .args(&args)
            .output()
            .expect("run portico g workflow");
        assert!(
            out.status.success(),
            "portico g workflow {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Duplicate workflow `def_id` without `--force` exits non-zero with actionable message.
    let dup_wf = Command::new(portico_bin())
        .args([
            "g",
            "workflow",
            "treasury_access",
            "--pattern=parallel",
            "--dir",
            &dir_str,
        ])
        .output()
        .expect("run duplicate portico g workflow");
    assert!(!dup_wf.status.success());
    let dup_stderr = String::from_utf8_lossy(&dup_wf.stderr);
    assert!(dup_stderr.contains("treasury_access"), "{dup_stderr}");
    assert!(dup_stderr.contains("--force"), "{dup_stderr}");

    // 5. `portico verify` validates starter + all 3 generated workflows & 4 seed instances with 0 violations!
    let verify = Command::new(portico_bin())
        .args(["verify", &dir_str])
        .output()
        .expect("run portico verify");
    assert!(
        verify.status.success(),
        "portico verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_stdout.contains("[PASS]"), "{verify_stdout}");
    assert!(
        verify_stdout.contains("Workflows verified: 4 definition(s)"),
        "expected 4 verified workflows, got:\n{verify_stdout}"
    );
    assert!(
        verify_stdout.contains("Workflow seed instances verified: 4 instance(s)"),
        "expected 4 verified workflow seed instances, got:\n{verify_stdout}"
    );

    // 6. Generate & merge personas via `portico g persona`.
    let persona_create = Command::new(portico_bin())
        .args([
            "g",
            "persona",
            "data_steward",
            "--scope=subdomain",
            "--domain=Finance",
            "--sub-domain=Treasury",
            "--dir",
            &dir_str,
        ])
        .output()
        .expect("run portico g persona data_steward");
    assert!(
        persona_create.status.success(),
        "portico g persona failed: {}",
        String::from_utf8_lossy(&persona_create.stderr)
    );

    let persona_merge = Command::new(portico_bin())
        .args([
            "g",
            "persona",
            "data_governor",
            "--scope=enterprise",
            "--dir",
            &dir_str,
        ])
        .output()
        .expect("run portico g persona data_governor");
    assert!(
        persona_merge.status.success(),
        "portico g persona merge failed: {}",
        String::from_utf8_lossy(&persona_merge.stderr)
    );

    let personas_json = fs::read_to_string(dir.join("test-data/persona-experiences.json"))
        .expect("read persona-experiences.json");
    assert!(personas_json.contains("\"data_steward\""));
    assert!(personas_json.contains("\"Finance\""));
    assert!(personas_json.contains("\"Treasury\""));
    assert!(personas_json.contains("\"sub_domain\""));
    assert!(personas_json.contains("\"data_governor\""));
    assert!(personas_json.contains("\"enterprise\""));

    // 7. `--help` and `g --help` document both new subgenerators.
    let help = Command::new(portico_bin())
        .args(["g", "--help"])
        .output()
        .expect("run portico g --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("workflow <name>"), "{help_out}");
    assert!(help_out.contains("persona <role>"), "{help_out}");

    let _ = fs::remove_dir_all(&dir);
}
