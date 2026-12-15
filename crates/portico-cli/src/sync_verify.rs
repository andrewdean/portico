//! Deterministic anti-drift sync (`portico sync`) and architectural fitness gate (`portico verify`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use portico_core::json::JsonValue;
use portico_core::{
    CapabilityManifest, DomainScope, PolicySet, StepId, UserId, ValidatedWorkflowDef,
    WidgetRuntime, WorkflowDefId, WorkflowNode,
};

use crate::planner::{CliError, PlannedFile, ResourceSet, to_kebab_case};
use crate::templates;

const SKIPPED_DIRS: &[&str] = &["target", "node_modules", ".git", ".cargo", "dist"];

/// Default per-widget raw JavaScript bundle budget in KiB (`256` KiB = `262_144` bytes).
pub const DEFAULT_WIDGET_BUDGET_KB: u64 = 256;
/// Environment variable overriding the per-widget bundle-size budget in KiB.
pub const ENV_WIDGET_BUDGET_KB: &str = "PORTICO_WIDGET_BUDGET_KB";

/// Discovered vertical slice manifest paired with its manifest path.
#[derive(Debug, Clone)]
pub struct DiscoveredSlice {
    /// Full path to `portico-slice.json`.
    pub manifest_path: PathBuf,
    /// Parsed `CapabilityManifest`.
    pub manifest: CapabilityManifest,
}

/// Recursively discovers all `portico-slice.json` files under `root`, skipping build/VCS dirs.
pub fn find_manifest_paths(root: &Path) -> Result<Vec<PathBuf>, CliError> {
    let mut found = Vec::new();
    walk_for_filename(root, "portico-slice.json", &mut found)?;
    found.sort();
    Ok(found)
}

fn walk_for_filename(
    dir: &Path,
    target_name: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), CliError> {
    let entries = fs::read_dir(dir).map_err(|e| CliError::io(dir, e))?;
    let mut children: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    children.sort();

    for path in children {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if !SKIPPED_DIRS.contains(&name) {
                walk_for_filename(&path, target_name, out)?;
            }
        } else if name == target_name {
            out.push(path);
        }
    }
    Ok(())
}

/// Loads and parses all `portico-slice.json` manifests under `root`.
pub fn discover_slices(root: &Path) -> Result<Vec<DiscoveredSlice>, CliError> {
    let paths = find_manifest_paths(root)?;
    let mut slices = Vec::with_capacity(paths.len());

    for manifest_path in paths {
        let raw = fs::read_to_string(&manifest_path).map_err(|e| CliError::io(&manifest_path, e))?;
        let manifest = CapabilityManifest::from_json(&raw).map_err(|e| {
            CliError::Parse(format!("{}: {e}", manifest_path.display()))
        })?;
        slices.push(DiscoveredSlice {
            manifest_path,
            manifest,
        });
    }

    slices.sort_by(|a, b| {
        a.manifest
            .id
            .as_str()
            .cmp(b.manifest.id.as_str())
            .then_with(|| a.manifest_path.cmp(&b.manifest_path))
    });
    Ok(slices)
}

// ---------------------------------------------------------------------------
// `portico sync`: Pure regeneration from discovered `portico-slice.json` files
// ---------------------------------------------------------------------------

/// Computes the deterministic set of derived ops & portal files for `portico sync`.
pub fn plan_sync(root: &Path) -> Result<Vec<PlannedFile>, CliError> {
    let slices = discover_slices(root)?;
    if slices.is_empty() {
        return Err(CliError::Usage(format!(
            "no portico-slice.json manifests found under '{}'",
            root.display()
        )));
    }
    Ok(plan_sync_from_manifests(
        &slices.iter().map(|s| &s.manifest).collect::<Vec<_>>(),
    ))
}

/// Pure function mapping parsed slice manifests to deterministic derived files.
pub fn plan_sync_from_manifests(manifests: &[&CapabilityManifest]) -> Vec<PlannedFile> {
    let mut sorted_manifests: Vec<&CapabilityManifest> = manifests.to_vec();
    sorted_manifests.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));

    let mut files = Vec::new();
    let mut aggregate_resources = ResourceSet::default();

    let mut netpol_docs = Vec::new();
    let mut strimzi_docs = Vec::new();
    let mut emitted_topics = BTreeSet::new();
    let mut valkey_lines = Vec::new();
    let mut importmap_scopes: Vec<(String, BTreeMap<String, String>)> = Vec::new();
    let mut slice_ids = Vec::with_capacity(sorted_manifests.len());
    let mut slice_netpols = Vec::with_capacity(sorted_manifests.len());
    let mut remote_slices = Vec::new();

    for manifest in &sorted_manifests {
        let has_pg = manifest.storage.postgres.is_some();
        let has_valkey = manifest.storage.valkey.is_some();
        let has_kafka = !manifest.messaging.produces.is_empty()
            || !manifest.messaging.consumes.is_empty()
            || manifest.search.is_some();
        let has_qdrant = manifest.search.is_some();

        let slice_res = ResourceSet {
            postgres: has_pg,
            valkey: has_valkey,
            kafka: has_kafka,
            qdrant: has_qdrant,
        };
        aggregate_resources = aggregate_resources.union(slice_res);
        slice_ids.push(manifest.id.as_str().to_owned());
        slice_netpols.push(templates::SliceNetpolSpec::from_manifest(manifest, slice_res));
        if let Some(remote) = templates::RemoteSliceDeploySpec::from_manifest(manifest, slice_res) {
            remote_slices.push(remote);
        }

        netpol_docs.push(templates::render_k8s_network_policy(&manifest.id, slice_res));

        if has_kafka {
            strimzi_docs.push(render_strimzi_for_manifest(manifest, &mut emitted_topics));
        }

        if let Some(vk) = &manifest.storage.valkey {
            let user = format!("slice_{}", manifest.id.as_str());
            let mut perms = vec!["+@read", "+@write", "+@keyspace"];
            if vk.features.iter().any(|f| f == "pubsub") {
                perms.push("+@pubsub");
            }
            valkey_lines.push(format!(
                "user {user} on >CHANGE_ME_DEV ~{}* {}",
                vk.prefix,
                perms.join(" ")
            ));
        }

        // Collect Topology 2.5 Tier-2 (`scoped-wc`) scopes for `portal-importmap.json`.
        let scoped_widgets: Vec<_> = manifest
            .widgets
            .iter()
            .filter(|w| w.runtime == WidgetRuntime::ScopedWc)
            .collect();
        if !scoped_widgets.is_empty() {
            let scope_key = format!("/mfe/{}/", manifest.id.as_str());
            let mut scope_map = BTreeMap::new();
            scope_map.insert(
                "@roc-forge/runtime".to_owned(),
                format!("/mfe/{}/vendor/roc-runtime.js", manifest.id.as_str()),
            );
            for w in scoped_widgets {
                scope_map.insert(format!("@portico/widget/{}", w.tag.as_str()), w.entry.clone());
            }
            importmap_scopes.push((scope_key, scope_map));
        }
    }

    files.push(PlannedFile::new(
        "deploy/k8s/network-policy.yaml",
        netpol_docs.join("---\n"),
        "Derived zero-trust K8s NetworkPolicies for all slices",
    ));
    files.push(PlannedFile::new(
        "deploy/k8s/kustomization.yaml",
        templates::render_sync_k8s_base_kustomization(),
        "Derived base Kustomization for zero-trust K8s NetworkPolicies",
    ));

    if !strimzi_docs.is_empty() {
        let mut all_strimzi = Vec::with_capacity(strimzi_docs.len() + 1);
        all_strimzi.push(templates::render_strimzi_kafka_bridge());
        all_strimzi.extend(strimzi_docs);
        files.push(PlannedFile::new(
            "deploy/strimzi/kafka-resources.yaml",
            all_strimzi.join("---\n"),
            "Derived Strimzi v1 KafkaBridge, KafkaTopic & KafkaUser CRDs",
        ));
    }

    if !valkey_lines.is_empty() {
        let mut acl = String::from(
            "# Auto-generated by `portico sync` — slice-isolated Valkey 8 ACLs.\nuser default off\nuser portico_kernel on >CHANGE_ME_DEV ~portico:* +@read +@write +@keyspace +@pubsub\n",
        );
        for line in &valkey_lines {
            acl.push_str(line);
            acl.push('\n');
        }
        files.push(PlannedFile::new(
            "deploy/valkey-acl.conf",
            acl,
            "Derived slice-isolated Valkey 8 ACL configuration",
        ));
    }

    if !aggregate_resources.is_empty() {
        files.push(PlannedFile::new(
            "docker-compose.dev.yml",
            templates::render_docker_compose("portico-workspace", aggregate_resources),
            "Derived local dev infrastructure (only requested resources)",
        ));
    }

    files.push(PlannedFile::new(
        "portal-importmap.json",
        templates::render_importmap(&importmap_scopes),
        "Derived Topology 2.5 Portal Import Map + scoped-wc scopes",
    ));

    // Production Kustomize overlay (`deploy/kustomize/`)
    files.push(PlannedFile::new(
        "deploy/kustomize/kustomization.yaml",
        templates::render_sync_kustomization(&remote_slices),
        "Derived production Kustomize overlay referencing portal, NetworkPolicies, and remote slices",
    ));
    files.push(PlannedFile::new(
        "deploy/kustomize/portal-deployment.yaml",
        templates::render_sync_portal_deployment(aggregate_resources, &remote_slices),
        "Derived non-root hardened Portal Deployment with /healthz probes and Prometheus annotations",
    ));
    files.push(PlannedFile::new(
        "deploy/kustomize/portal-service.yaml",
        templates::render_sync_portal_service(),
        "Derived Portal ClusterIP Service with Prometheus scrape annotations",
    ));
    for remote in &remote_slices {
        files.push(PlannedFile::new(
            format!("deploy/kustomize/{}", remote.kustomize_filename()),
            templates::render_sync_remote_slice_manifest(remote),
            format!(
                "Derived Kustomize Deployment & Service for remote slice '{}'",
                remote.slice_id
            ),
        ));
    }

    // Production Helm chart (`deploy/helm/portico-portal/`)
    files.push(PlannedFile::new(
        "deploy/helm/portico-portal/Chart.yaml",
        templates::render_sync_helm_chart(),
        "Derived Topology 2.5 Portico Portal Helm chart metadata",
    ));
    files.push(PlannedFile::new(
        "deploy/helm/portico-portal/values.yaml",
        templates::render_sync_helm_values(aggregate_resources, &slice_netpols, &remote_slices),
        "Derived Topology 2.5 Portico Portal Helm values (resources, env, metrics, slices)",
    ));
    files.push(PlannedFile::new(
        "deploy/helm/portico-portal/templates/deployment.yaml",
        templates::render_sync_helm_deployment_template(),
        "Derived Helm Deployment Go template for Portico Portal",
    ));
    files.push(PlannedFile::new(
        "deploy/helm/portico-portal/templates/service.yaml",
        templates::render_sync_helm_service_template(),
        "Derived Helm Service Go template for Portico Portal",
    ));
    files.push(PlannedFile::new(
        "deploy/helm/portico-portal/templates/networkpolicies.yaml",
        templates::render_sync_helm_networkpolicies_template(),
        "Derived Helm zero-trust NetworkPolicies Go template",
    ));

    // Pre-wired Grafana Dashboard (`deploy/grafana/portico-portal-dashboard.json`)
    files.push(PlannedFile::new(
        "deploy/grafana/portico-portal-dashboard.json",
        templates::render_sync_grafana_dashboard(&slice_ids),
        "Derived pre-wired Grafana dashboard JSON for Portal operations & workflow SLAs",
    ));

    files
}

fn render_strimzi_for_manifest(
    manifest: &CapabilityManifest,
    emitted_topics: &mut BTreeSet<String>,
) -> String {
    let ns = manifest.id.as_str();
    let user = format!("portico-slice-{}", to_kebab_case(ns));
    let mut topics = BTreeSet::new();
    for p in &manifest.messaging.produces {
        topics.insert(p.topic.as_str().to_owned());
    }
    for c in &manifest.messaging.consumes {
        topics.insert(c.dlq.as_str().to_owned());
    }
    if let Some(search) = &manifest.search {
        topics.insert(search.kafka_topic.as_str().to_owned());
    }

    let mut docs = Vec::new();
    for topic in topics {
        if !emitted_topics.insert(topic.clone()) {
            continue;
        }
        let meta_name = templates::dns1123_k8s_name(&topic);
        docs.push(format!(
            r"apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata:
  name: {meta_name}
  labels:
    strimzi.io/cluster: portico-kafka
    portico.io/slice: {ns}
spec:
  topicName: {topic}
  partitions: 3
  replicas: 1
"
        ));
    }

    let mut acl_entries = format!(
        "      - resource:\n          type: topic\n          name: portico.{ns}.\n          patternType: prefix\n        operations: [Write, Describe]\n      - resource:\n          type: topic\n          name: portico.dlq.{ns}\n          patternType: prefix\n        operations: [Write, Read, Describe]\n"
    );
    for c in &manifest.messaging.consumes {
        let consume_topic = c.topic.as_str();
        let group_id = &c.group_id;
        acl_entries.push_str(&format!(
            "      - resource:\n          type: topic\n          name: {consume_topic}\n          patternType: literal\n        operations: [Read, Describe]\n      - resource:\n          type: group\n          name: {group_id}\n          patternType: literal\n        operations: [Read]\n"
        ));
    }

    docs.push(format!(
        r"apiVersion: kafka.strimzi.io/v1
kind: KafkaUser
metadata:
  name: {user}
  labels:
    strimzi.io/cluster: portico-kafka
    portico.io/slice: {ns}
spec:
  authentication:
    type: tls
  authorization:
    type: simple
    acls:
{acl_entries}"
    ));

    docs.join("---\n")
}

// ---------------------------------------------------------------------------
// `portico verify`: Architectural Fitness Gate
// ---------------------------------------------------------------------------

/// Verification result for a single vertical slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceVerifyResult {
    /// Path to the slice's `portico-slice.json`.
    pub manifest_path: PathBuf,
    /// Parsed `SliceId`, if manifest JSON parsed successfully.
    pub slice_id: Option<String>,
    /// Number of checks executed cleanly.
    pub checks_passed: usize,
    /// Ordered list of architectural violations discovered.
    pub violations: Vec<String>,
}

impl SliceVerifyResult {
    /// Returns true if this slice passed all architectural fitness checks.
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Measured size metrics for a single compiled `.js` widget bundle under `static/gen/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidgetBundleMetric {
    /// Path relative to `static/gen` (e.g. `TradesTable.js`).
    pub file_name: String,
    /// Full path to the `.js` bundle on disk.
    pub path: PathBuf,
    /// Total raw file size in bytes.
    pub raw_bytes: u64,
    /// Count of non-ASCII-whitespace bytes (deterministic minified-payload proxy).
    pub non_ws_bytes: u64,
    /// Configured raw byte budget applied to this bundle.
    pub max_bytes: u64,
}

impl WidgetBundleMetric {
    /// Returns `true` when `raw_bytes <= max_bytes`.
    pub const fn within_budget(&self) -> bool {
        self.raw_bytes <= self.max_bytes
    }
}

/// Outcome of inspecting all `.js` bundles in `<project_dir>/static/gen`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WidgetBudgetReport {
    /// Effective per-bundle raw byte budget.
    pub max_bytes: u64,
    /// Measured metrics for every discovered `.js` bundle, sorted by relative path.
    pub bundles: Vec<WidgetBundleMetric>,
    /// Actionable budget violation errors for any bundle exceeding `max_bytes`.
    pub errors: Vec<String>,
}

/// Resolves the effective widget bundle-size budget in bytes from `PORTICO_WIDGET_BUDGET_KB`
/// (defaulting to [`DEFAULT_WIDGET_BUDGET_KB`] = `256` KiB when unset or unparseable).
pub fn configured_widget_budget_bytes() -> u64 {
    std::env::var(ENV_WIDGET_BUDGET_KB)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_WIDGET_BUDGET_KB)
        .saturating_mul(1024)
}

/// Formats a byte count in KiB rounded to 1 decimal place using pure integer arithmetic.
fn format_kib(bytes: u64) -> String {
    let tenths = bytes.saturating_mul(10).saturating_add(512) / 1024;
    format!("{}.{} KiB", tenths / 10, tenths % 10)
}

/// Inspects all `.js` widget bundles under `gen_dir` (when the directory exists) against
/// `max_bytes` raw bytes per bundle, computing both raw and non-whitespace byte metrics.
pub fn check_widget_bundle_budgets(gen_dir: &Path, max_bytes: u64) -> WidgetBudgetReport {
    if !gen_dir.is_dir() {
        return WidgetBudgetReport {
            max_bytes,
            bundles: Vec::new(),
            errors: Vec::new(),
        };
    }

    let mut js_paths = Vec::new();
    collect_js_files_recursive(gen_dir, &mut js_paths);
    js_paths.sort();

    let mut bundles = Vec::with_capacity(js_paths.len());
    let mut errors = Vec::new();

    for path in js_paths {
        let file_name = path
            .strip_prefix(gen_dir)
            .unwrap_or(&path)
            .display()
            .to_string();

        match fs::read(&path) {
            Ok(bytes) => {
                let raw_bytes = bytes.len() as u64;
                let non_ws_bytes = bytes
                    .iter()
                    .filter(|b| !b.is_ascii_whitespace())
                    .count() as u64;
                let metric = WidgetBundleMetric {
                    file_name: file_name.clone(),
                    path,
                    raw_bytes,
                    non_ws_bytes,
                    max_bytes,
                };
                if !metric.within_budget() {
                    errors.push(format!(
                        "widget bundle budget exceeded: '{file_name}' is {} ({raw_bytes} B raw, {} non-ws), exceeding the {} ({max_bytes} B) budget (adjust {ENV_WIDGET_BUDGET_KB} or split the widget)",
                        format_kib(raw_bytes),
                        format_kib(non_ws_bytes),
                        format_kib(max_bytes),
                    ));
                }
                bundles.push(metric);
            }
            Err(err) => {
                errors.push(format!(
                    "widget bundle budget ({file_name}): failed to read bundle: {err}"
                ));
            }
        }
    }

    WidgetBudgetReport {
        max_bytes,
        bundles,
        errors,
    }
}

fn collect_js_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    children.sort();

    for path in children {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if !SKIPPED_DIRS.contains(&name) {
                collect_js_files_recursive(&path, out);
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("js") {
            out.push(path);
        }
    }
}

/// Subresource Integrity (SRI) digest entry for a single JavaScript asset bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SriAssetEntry {
    /// Canonical web-relative asset path (e.g. `/static/gen/TradesTable.js`).
    pub path: String,
    /// Raw file size in bytes.
    pub bytes: u64,
    /// W3C Subresource Integrity token (`"sha256-<standard-base64>"`).
    pub integrity: String,
}

/// Deterministically computes W3C Subresource Integrity (`sha256-<base64>`) digests
/// for all `.js` bundles under `<static_dir>/gen` and `<static_dir>/shared`, sorted by `path`.
pub fn compute_sri_manifest(static_dir: &Path) -> Vec<SriAssetEntry> {
    let mut entries: Vec<SriAssetEntry> = ["gen", "shared"]
        .into_iter()
        .flat_map(|subdir| {
            let dir = static_dir.join(subdir);
            let mut js_paths = Vec::new();
            if dir.is_dir() {
                collect_js_files_recursive(&dir, &mut js_paths);
            }
            js_paths.into_iter().filter_map(move |file_path| {
                let raw = fs::read(&file_path).ok()?;
                let rel = file_path
                    .strip_prefix(&dir)
                    .unwrap_or(&file_path)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let digest = sha256(&raw);
                Some(SriAssetEntry {
                    path: format!("/static/{subdir}/{rel}"),
                    bytes: raw.len() as u64,
                    integrity: format!("sha256-{}", base64_encode(&digest)),
                })
            })
        })
        .collect();

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Pure-Rust zero-dependency FIPS 180-4 SHA-256 digest.
fn sha256(data: &[u8]) -> [u8; portico_core::constants::SHA256_DIGEST_BYTES] {
    use portico_core::constants::{
        SHA256_BLOCK_BYTES, SHA256_INITIAL_WORDS, SHA256_MAX_PADDING_BYTES, SHA256_PAD_TARGET_MOD,
    };
    let mut state: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + SHA256_MAX_PADDING_BYTES);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % SHA256_BLOCK_BYTES) != SHA256_PAD_TARGET_MOD {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(SHA256_BLOCK_BYTES) {
        let mut schedule = [0u32; SHA256_BLOCK_BYTES];
        for (i, word) in schedule.iter_mut().take(SHA256_INITIAL_WORDS).enumerate() {
            let offset = i * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for i in SHA256_INITIAL_WORDS..SHA256_BLOCK_BYTES {
            let s0 = schedule[i - 15].rotate_right(7)
                ^ schedule[i - 15].rotate_right(18)
                ^ (schedule[i - 15] >> 3);
            let s1 = schedule[i - 2].rotate_right(17)
                ^ schedule[i - 2].rotate_right(19)
                ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[i - 7])
                .wrapping_add(s1);
        }

        let [
            mut reg_a,
            mut reg_b,
            mut reg_c,
            mut reg_d,
            mut reg_e,
            mut reg_f,
            mut reg_g,
            mut reg_h,
        ] = state;
        for i in 0..64 {
            let s1 = reg_e.rotate_right(6) ^ reg_e.rotate_right(11) ^ reg_e.rotate_right(25);
            let ch = (reg_e & reg_f) ^ ((!reg_e) & reg_g);
            let temp1 = reg_h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(schedule[i]);
            let s0 = reg_a.rotate_right(2) ^ reg_a.rotate_right(13) ^ reg_a.rotate_right(22);
            let maj = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
            let temp2 = s0.wrapping_add(maj);

            reg_h = reg_g;
            reg_g = reg_f;
            reg_f = reg_e;
            reg_e = reg_d.wrapping_add(temp1);
            reg_d = reg_c;
            reg_c = reg_b;
            reg_b = reg_a;
            reg_a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(reg_a);
        state[1] = state[1].wrapping_add(reg_b);
        state[2] = state[2].wrapping_add(reg_c);
        state[3] = state[3].wrapping_add(reg_d);
        state[4] = state[4].wrapping_add(reg_e);
        state[5] = state[5].wrapping_add(reg_f);
        state[6] = state[6].wrapping_add(reg_g);
        state[7] = state[7].wrapping_add(reg_h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust zero-dependency standard RFC 4648 Base64 encoder (with `=` padding).
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);

        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Outcome of validating `test-data/workflows.json` workflow DAGs, form schemas, SLA policies,
/// and any externalized `test-data/workflow-instances/*.json` seed fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkflowVerifyReport {
    /// Count of workflow definitions that passed full parse-time invariant validation.
    pub verified_count: usize,
    /// Count of seeded workflow instances that passed schema, scope, and replay form validation.
    pub instances_verified: usize,
    /// Actionable workflow verification violations.
    pub errors: Vec<String>,
}

/// Validates every workflow definition + form schema bundle in `workflows_path`
/// (`test-data/workflows.json`) via [`ValidatedWorkflowDef::from_json_str`], and validates
/// any inline `seed_instances` plus externalized `<test-data>/workflow-instances/*.json` files.
pub fn check_workflow_definitions(workflows_path: &Path) -> WorkflowVerifyReport {
    if !workflows_path.exists() {
        return WorkflowVerifyReport::default();
    }

    let raw = match fs::read_to_string(workflows_path) {
        Ok(src) => src,
        Err(err) => {
            return WorkflowVerifyReport {
                verified_count: 0,
                instances_verified: 0,
                errors: vec![format!(
                    "workflows ({}): failed to read file: {err}",
                    workflows_path.display()
                )],
            };
        }
    };

    let root = match JsonValue::parse(&raw) {
        Ok(val) => val,
        Err(err) => {
            return WorkflowVerifyReport {
                verified_count: 0,
                instances_verified: 0,
                errors: vec![format!(
                    "workflows ({}): invalid JSON: {err}",
                    workflows_path.display()
                )],
            };
        }
    };

    let Some(root_obj) = root.as_object() else {
        return WorkflowVerifyReport {
            verified_count: 0,
            instances_verified: 0,
            errors: vec![format!(
                "workflows ({}): expected top-level JSON object with a 'definitions' array",
                workflows_path.display()
            )],
        };
    };

    let Some(definitions) = root_obj.get("definitions").and_then(JsonValue::as_array) else {
        return WorkflowVerifyReport {
            verified_count: 0,
            instances_verified: 0,
            errors: vec![format!(
                "workflows ({}): expected top-level JSON object with a 'definitions' array",
                workflows_path.display()
            )],
        };
    };

    let mut verified_count = 0usize;
    let mut errors = Vec::new();
    let mut seen_defs: BTreeSet<(String, u32)> = BTreeSet::new();
    let mut validated_defs: BTreeMap<String, ValidatedWorkflowDef> = BTreeMap::new();

    for (idx, entry) in definitions.iter().enumerate() {
        let Some(entry_obj) = entry.as_object() else {
            errors.push(format!(
                "workflows ({}): definitions[{idx}] must be a JSON object",
                workflows_path.display()
            ));
            continue;
        };

        let Some(def_val) = entry_obj.get("definition") else {
            errors.push(format!(
                "workflows ({}): definitions[{idx}] is missing 'definition' field",
                workflows_path.display()
            ));
            continue;
        };

        let def_label = def_val
            .as_object()
            .and_then(|o| o.get("id"))
            .and_then(JsonValue::as_str)
            .map_or_else(|| format!("definitions[{idx}]"), str::to_owned);

        let Some(forms_val) = entry_obj.get("form_schemas") else {
            errors.push(format!(
                "workflows ({}) [{def_label}]: missing 'form_schemas' field",
                workflows_path.display()
            ));
            continue;
        };

        let def_json = def_val.to_compact_string();
        let forms_json = forms_val.to_compact_string();

        match ValidatedWorkflowDef::from_json_str(&def_json, &forms_json) {
            Ok(validated) => {
                let key = (validated.id().as_str().to_owned(), validated.version().get());
                if seen_defs.insert(key) {
                    verified_count += 1;
                    validated_defs.insert(validated.id().as_str().to_owned(), validated);
                } else {
                    errors.push(format!(
                        "workflows ({}) [{def_label}]: duplicate workflow definition '{}' version {}",
                        workflows_path.display(),
                        validated.id(),
                        validated.version(),
                    ));
                }
            }
            Err(err) => {
                errors.push(format!(
                    "workflows ({}) [{def_label}]: {err}",
                    workflows_path.display()
                ));
            }
        }
    }

    let mut instances_verified = 0usize;
    let mut seen_seed_ids: BTreeSet<String> = BTreeSet::new();

    if let Some(inline_seeds) = root_obj.get("seed_instances").and_then(JsonValue::as_array) {
        let source_label = workflows_path.display().to_string();
        for (idx, seed) in inline_seeds.iter().enumerate() {
            if validate_seed_instance_json(
                seed,
                idx,
                &source_label,
                &validated_defs,
                &mut seen_seed_ids,
                &mut errors,
            ) {
                instances_verified += 1;
            }
        }
    }

    if let Some(instances_dir) = workflows_path.parent().map(|p| p.join("workflow-instances"))
        && instances_dir.is_dir()
    {
        instances_verified += check_workflow_instance_dir(
            &instances_dir,
            &validated_defs,
            &mut seen_seed_ids,
            &mut errors,
        );
    }

    WorkflowVerifyReport {
        verified_count,
        instances_verified,
        errors,
    }
}

fn check_workflow_instance_dir(
    dir: &Path,
    validated_defs: &BTreeMap<String, ValidatedWorkflowDef>,
    seen_seed_ids: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) -> usize {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            errors.push(format!(
                "workflow-instances ({}): failed to read directory: {err}",
                dir.display()
            ));
            return 0;
        }
    };

    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .collect();
    files.sort();

    let mut verified = 0usize;
    for file_path in files {
        let label = file_path.display().to_string();
        let raw = match fs::read_to_string(&file_path) {
            Ok(src) => src,
            Err(err) => {
                errors.push(format!("workflow-instances ({label}): failed to read file: {err}"));
                continue;
            }
        };
        let parsed = match JsonValue::parse(&raw) {
            Ok(val) => val,
            Err(err) => {
                errors.push(format!("workflow-instances ({label}): invalid JSON: {err}"));
                continue;
            }
        };
        let Some(obj) = parsed.as_object() else {
            errors.push(format!(
                "workflow-instances ({label}): expected top-level JSON object"
            ));
            continue;
        };
        if obj
            .get("persona")
            .and_then(JsonValue::as_str)
            .is_none_or(|p| p.trim().is_empty())
        {
            errors.push(format!(
                "workflow-instances ({label}): missing non-empty 'persona' field"
            ));
            continue;
        }
        let Some(instances) = obj.get("instances").and_then(JsonValue::as_array) else {
            errors.push(format!(
                "workflow-instances ({label}): missing 'instances' array"
            ));
            continue;
        };
        for (idx, seed) in instances.iter().enumerate() {
            if validate_seed_instance_json(
                seed,
                idx,
                &label,
                validated_defs,
                seen_seed_ids,
                errors,
            ) {
                verified += 1;
            }
        }
    }

    verified
}

fn validate_seed_instance_json(
    seed: &JsonValue,
    idx: usize,
    source_label: &str,
    validated_defs: &BTreeMap<String, ValidatedWorkflowDef>,
    seen_seed_ids: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) -> bool {
    let before_errors = errors.len();
    let Some(obj) = seed.as_object() else {
        errors.push(format!(
            "workflow-instances ({source_label}): instances[{idx}] must be a JSON object"
        ));
        return false;
    };

    let seed_label = obj
        .get("seed_id")
        .and_then(JsonValue::as_str)
        .map_or_else(|| format!("instances[{idx}]"), str::to_owned);

    if let Some(seed_id) = obj.get("seed_id").and_then(JsonValue::as_str)
        && !seen_seed_ids.insert(seed_id.to_owned())
    {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: duplicate seed_id '{seed_id}'"
        ));
    }

    let Some(def_id_raw) = obj.get("def_id").and_then(JsonValue::as_str) else {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: missing string 'def_id'"
        ));
        return false;
    };

    if let Err(err) = WorkflowDefId::parse(def_id_raw) {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: invalid def_id '{def_id_raw}': {err}"
        ));
        return false;
    }

    let Some(def) = validated_defs.get(def_id_raw) else {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: references unknown workflow def_id '{def_id_raw}'"
        ));
        return false;
    };

    match obj.get("initiator_id").and_then(JsonValue::as_str) {
        Some(uid) => {
            if let Err(err) = UserId::parse(uid) {
                errors.push(format!(
                    "workflow-instances ({source_label}) [{seed_label}]: invalid initiator_id '{uid}': {err}"
                ));
            }
        }
        None => errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: missing string 'initiator_id'"
        )),
    }

    match obj.get("scope") {
        Some(scope_val) => {
            let scope_json = scope_val.to_compact_string();
            if let Err(err) = DomainScope::from_json_str(&scope_json) {
                errors.push(format!(
                    "workflow-instances ({source_label}) [{seed_label}]: invalid DomainScope: {err}"
                ));
            }
        }
        None => errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: missing 'scope' object"
        )),
    }

    if let Some(start_form_id) = def.start_form_schema_id()
        && let Some(schema) = def.form_schema(start_form_id)
    {
        let values_json = obj
            .get("initial_values")
            .map_or_else(|| "{}".to_owned(), JsonValue::to_compact_string);
        if let Err(field_errs) = schema.parse_submission_json(&values_json, 0) {
            let detail: Vec<String> = field_errs.iter().map(ToString::to_string).collect();
            errors.push(format!(
                "workflow-instances ({source_label}) [{seed_label}]: invalid start form '{}': {}",
                start_form_id.as_str(),
                detail.join("; ")
            ));
        }
    }

    if let Some(replays) = obj.get("replay_steps").and_then(JsonValue::as_array) {
        for (ridx, replay) in replays.iter().enumerate() {
            validate_replay_step_json(
                replay,
                ridx,
                &seed_label,
                source_label,
                def,
                errors,
            );
        }
    }

    errors.len() == before_errors
}

fn validate_replay_step_json(
    replay: &JsonValue,
    ridx: usize,
    seed_label: &str,
    source_label: &str,
    def: &ValidatedWorkflowDef,
    errors: &mut Vec<String>,
) {
    let Some(robj) = replay.as_object() else {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: replay_steps[{ridx}] must be an object"
        ));
        return;
    };

    let Some(step_id_raw) = robj.get("step_id").and_then(JsonValue::as_str) else {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: replay_steps[{ridx}] missing 'step_id'"
        ));
        return;
    };

    let step_id = match StepId::parse(step_id_raw) {
        Ok(id) => id,
        Err(err) => {
            errors.push(format!(
                "workflow-instances ({source_label}) [{seed_label}]: replay_steps[{ridx}] invalid step_id '{step_id_raw}': {err}"
            ));
            return;
        }
    };

    let Some(node) = def.node(&step_id) else {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}]: replay_steps[{ridx}] references unknown step '{step_id_raw}' in '{}'",
            def.id().as_str()
        ));
        return;
    };

    match robj.get("actor_id").and_then(JsonValue::as_str) {
        Some(actor) => {
            if let Err(err) = UserId::parse(actor) {
                errors.push(format!(
                    "workflow-instances ({source_label}) [{seed_label}] step '{step_id_raw}': invalid actor_id '{actor}': {err}"
                ));
            }
        }
        None => errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}] step '{step_id_raw}': missing 'actor_id'"
        )),
    }

    let outcome_raw = robj
        .get("outcome")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let (valid_outcomes, form_schema_id): (&[&str], Option<&portico_core::FormSchemaId>) = match node {
        WorkflowNode::Approval { form_schema_id, .. } => (
            &["approved", "rejected", "changes_requested"],
            Some(form_schema_id),
        ),
        WorkflowNode::Acknowledgement {
            attestation_form_id,
            ..
        } => (&["acknowledged"], attestation_form_id.as_ref()),
        WorkflowNode::HumanTask { form_schema_id, .. } => (&["completed"], Some(form_schema_id)),
        _ => {
            errors.push(format!(
                "workflow-instances ({source_label}) [{seed_label}] step '{step_id_raw}': cannot replay automated/control-flow node"
            ));
            return;
        }
    };

    if !valid_outcomes.contains(&outcome_raw) {
        errors.push(format!(
            "workflow-instances ({source_label}) [{seed_label}] step '{step_id_raw}': invalid outcome '{outcome_raw}' (expected one of {})",
            valid_outcomes.join(", ")
        ));
    }

    if let Some(fid) = form_schema_id
        && let Some(schema) = def.form_schema(fid)
    {
        let values_json = robj
            .get("values")
            .map_or_else(|| "{}".to_owned(), JsonValue::to_compact_string);
        if let Err(field_errs) = schema.parse_submission_json(&values_json, 0) {
            let detail: Vec<String> = field_errs.iter().map(ToString::to_string).collect();
            errors.push(format!(
                "workflow-instances ({source_label}) [{seed_label}] step '{step_id_raw}': invalid form '{}': {}",
                fid.as_str(),
                detail.join("; ")
            ));
        }
    }
}


/// Complete architectural fitness gate report for `portico verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Scanned root directory.
    pub root: PathBuf,
    /// Per-slice verification results.
    pub slices: Vec<SliceVerifyResult>,
    /// Top-level workspace errors (e.g. zero manifests found, bundle budget, workflow, or contract violations).
    pub global_errors: Vec<String>,
    /// Measured `.js` widget bundle sizes under `<root>/static/gen` (when present).
    pub widget_bundles: Vec<WidgetBundleMetric>,
    /// Computed W3C Subresource Integrity (`sha256-<base64>`) digests under `<root>/static`.
    pub sri_assets: Vec<SriAssetEntry>,
    /// Count of verified workflow definitions from `<root>/test-data/workflows.json` (when present).
    pub workflows_verified: usize,
    /// Count of verified workflow seed instances from `test-data/workflow-instances/*.json` (when present).
    pub workflow_instances_verified: usize,
}

impl VerifyReport {
    /// Returns true if every discovered slice passed with zero violations and no global errors.
    pub fn is_ok(&self) -> bool {
        self.global_errors.is_empty()
            && !self.slices.is_empty()
            && self.slices.iter().all(SliceVerifyResult::is_ok)
    }

    /// Total count of violations across all slices plus global errors.
    pub fn total_violations(&self) -> usize {
        self.global_errors.len()
            + self
                .slices
                .iter()
                .map(|s| s.violations.len())
                .sum::<usize>()
    }
}

impl fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.is_ok() { "PASS" } else { "FAIL" };
        writeln!(
            f,
            "portico verify [{status}] root={} ({} slice(s), {} violation(s))",
            self.root.display(),
            self.slices.len(),
            self.total_violations()
        )?;

        for err in &self.global_errors {
            writeln!(f, "  [FAIL] {err}")?;
        }

        for slice in &self.slices {
            let label = slice.slice_id.as_deref().unwrap_or("<unparsed>");
            if slice.is_ok() {
                writeln!(
                    f,
                    "  [PASS] {label} ({}) — {} check(s) passed",
                    slice.manifest_path.display(),
                    slice.checks_passed
                )?;
            } else {
                writeln!(
                    f,
                    "  [FAIL] {label} ({}) — {} violation(s)",
                    slice.manifest_path.display(),
                    slice.violations.len()
                )?;
                for v in &slice.violations {
                    writeln!(f, "         - {v}")?;
                }
            }
        }

        if let Some(first) = self.widget_bundles.first() {
            writeln!(
                f,
                "  Widget Bundle Budgets (static/gen, limit={}):",
                format_kib(first.max_bytes)
            )?;
            for bundle in &self.widget_bundles {
                let badge = if bundle.within_budget() {
                    "PASS"
                } else {
                    "FAIL"
                };
                writeln!(
                    f,
                    "    [{badge}] {} — {} raw ({} non-ws)",
                    bundle.file_name,
                    format_kib(bundle.raw_bytes),
                    format_kib(bundle.non_ws_bytes),
                )?;
            }
        }

        if !self.sri_assets.is_empty() {
            writeln!(
                f,
                "  SRI Digests computed: {} JS bundles (sha256)",
                self.sri_assets.len()
            )?;
        }

        if self.workflows_verified > 0 {
            writeln!(
                f,
                "  Workflows verified: {} definition(s)",
                self.workflows_verified
            )?;
        }

        if self.workflow_instances_verified > 0 {
            writeln!(
                f,
                "  Workflow seed instances verified: {} instance(s)",
                self.workflow_instances_verified
            )?;
        }

        Ok(())
    }
}

/// Runs the full `portico verify` architectural fitness gate on `root`.
pub fn verify_workspace(root: &Path) -> Result<VerifyReport, CliError> {
    let manifest_paths = find_manifest_paths(root)?;
    if manifest_paths.is_empty() {
        return Ok(VerifyReport {
            root: root.to_path_buf(),
            slices: Vec::new(),
            global_errors: vec![format!(
                "no portico-slice.json manifests found under '{}'",
                root.display()
            )],
            widget_bundles: Vec::new(),
            sri_assets: Vec::new(),
            workflows_verified: 0,
            workflow_instances_verified: 0,
        });
    }

    let results: Vec<SliceVerifyResult> = manifest_paths
        .iter()
        .map(|manifest_path| verify_single_slice(manifest_path))
        .collect();

    let budget_report =
        check_widget_bundle_budgets(&root.join("static/gen"), configured_widget_budget_bytes());
    let sri_assets = compute_sri_manifest(&root.join("static"));
    let workflow_report = check_workflow_definitions(&root.join("test-data/workflows.json"));

    let mut global_errors = budget_report.errors;
    global_errors.extend(workflow_report.errors);

    Ok(VerifyReport {
        root: root.to_path_buf(),
        slices: results,
        global_errors,
        widget_bundles: budget_report.bundles,
        sri_assets,
        workflows_verified: workflow_report.verified_count,
        workflow_instances_verified: workflow_report.instances_verified,
    })
}

fn verify_single_slice(manifest_path: &Path) -> SliceVerifyResult {
    let slice_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut violations = Vec::new();
    let mut checks_passed = 0usize;

    let raw = match fs::read_to_string(manifest_path) {
        Ok(s) => s,
        Err(e) => {
            return SliceVerifyResult {
                manifest_path: manifest_path.to_path_buf(),
                slice_id: None,
                checks_passed: 0,
                violations: vec![format!("failed to read manifest: {e}")],
            };
        }
    };

    let manifest = match CapabilityManifest::from_json(&raw) {
        Ok(m) => {
            checks_passed += 1;
            m
        }
        Err(e) => {
            return SliceVerifyResult {
                manifest_path: manifest_path.to_path_buf(),
                slice_id: None,
                checks_passed: 0,
                violations: vec![format!("invalid portico-slice.json: {e}")],
            };
        }
    };

    // 1. Validate manifest invariants via `portico-core`.
    let manifest_violations = manifest.validate_manifest();
    if manifest_violations.is_empty() {
        checks_passed += 1;
    } else {
        for mv in manifest_violations {
            violations.push(format!("manifest: {mv}"));
        }
    }

    // 2. Parse & namespace-check every `policies/*.cedar` file (and declared cedar_policies path).
    let cedar_files = collect_cedar_files(slice_dir, &manifest.security.cedar_policies);
    if cedar_files.is_empty() {
        violations.push(format!(
            "cedar: no Cedar policy files found (expected '{}')",
            manifest.security.cedar_policies
        ));
    } else {
        for cedar_path in cedar_files {
            match fs::read_to_string(&cedar_path) {
                Ok(src) => match PolicySet::parse(&src) {
                    Ok(policy_set) => match policy_set.validate_slice_namespace(&manifest.id) {
                        Ok(()) => checks_passed += 1,
                        Err(err) => violations.push(format!(
                            "cedar ({}): {err}",
                            cedar_path.display()
                        )),
                    },
                    Err(err) => violations.push(format!(
                        "cedar ({}): {err}",
                        cedar_path.display()
                    )),
                },
                Err(err) => violations.push(format!(
                    "cedar ({}): failed to read file: {err}",
                    cedar_path.display()
                )),
            }
        }
    }

    // 3. Scan `migrations/*.sql` for zero cross-slice `slice_<other>.` references.
    let sql_files = collect_files_with_ext(&slice_dir.join("migrations"), "sql");
    for sql_path in sql_files {
        match fs::read_to_string(&sql_path) {
            Ok(sql) => {
                let bad_refs = find_cross_slice_sql_refs(&sql, manifest.id.as_str());
                if bad_refs.is_empty() {
                    checks_passed += 1;
                } else {
                    for foreign_schema in bad_refs {
                        violations.push(format!(
                            "sql ({}): cross-slice schema reference '{foreign_schema}' is forbidden (owning schema is '{}')",
                            sql_path.display(),
                            manifest.id.postgres_schema(),
                        ));
                    }
                }
            }
            Err(err) => violations.push(format!(
                "sql ({}): failed to read migration: {err}",
                sql_path.display()
            )),
        }
    }

    // 4. Verify widget tags in `portico-slice.json` match `[component.<tag>]` in sibling `roc-forge.toml`.
    let roc_js_candidates = [slice_dir.join("roc-forge.toml"), slice_dir.join("ui/roc-forge.toml")];
    for toml_path in roc_js_candidates.into_iter().filter(|p| p.is_file()) {
        match fs::read_to_string(&toml_path) {
            Ok(toml_src) => {
                let toml_tags = extract_roc_js_component_tags(&toml_src);
                let manifest_roc_tags: BTreeSet<String> = manifest
                    .widgets
                    .iter()
                    .filter(|w| matches!(w.runtime, WidgetRuntime::RocWc | WidgetRuntime::ScopedWc))
                    .map(|w| w.tag.as_str().to_owned())
                    .collect();

                let mut parity_ok = true;
                for m_tag in &manifest_roc_tags {
                    if !toml_tags.contains(m_tag) {
                        parity_ok = false;
                        violations.push(format!(
                            "roc-forge parity ({}): widget tag '{m_tag}' declared in portico-slice.json is missing [component.{m_tag}]",
                            toml_path.display()
                        ));
                    }
                }
                for t_tag in &toml_tags {
                    if !manifest_roc_tags.contains(t_tag) {
                        parity_ok = false;
                        violations.push(format!(
                            "roc-forge parity ({}): [component.{t_tag}] is not declared in portico-slice.json widgets[]",
                            toml_path.display()
                        ));
                    }
                }
                if parity_ok {
                    checks_passed += 1;
                }
            }
            Err(err) => violations.push(format!(
                "roc-forge parity ({}): failed to read file: {err}",
                toml_path.display()
            )),
        }
    }

    SliceVerifyResult {
        manifest_path: manifest_path.to_path_buf(),
        slice_id: Some(manifest.id.as_str().to_owned()),
        checks_passed,
        violations,
    }
}

fn collect_cedar_files(slice_dir: &Path, declared_rel: &str) -> Vec<PathBuf> {
    let mut paths = BTreeSet::new();
    for p in collect_files_with_ext(&slice_dir.join("policies"), "cedar") {
        paths.insert(p);
    }
    let declared = slice_dir.join(declared_rel.trim_start_matches("./"));
    if declared.is_file() {
        paths.insert(declared);
    }
    paths.into_iter().collect()
}

fn collect_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    files.sort();
    files
}

/// Scans SQL text for any `slice_<other>.` or `CREATE SCHEMA ... slice_<other>` reference
/// belonging to a slice other than `own_slice_id`.
pub fn find_cross_slice_sql_refs(sql: &str, own_slice_id: &str) -> Vec<String> {
    let own_schema = format!("slice_{own_slice_id}");
    let mut violations = BTreeSet::new();

    for raw_line in sql.lines() {
        // Strip `--` SQL line comments so explanatory comments never trigger false positives.
        let line = raw_line.split("--").next().unwrap_or("");
        let bytes = line.as_bytes();
        let mut i = 0usize;

        while i + 6 < bytes.len() {
            let starts_word = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if starts_word && line[i..].starts_with("slice_") {
                let start = i;
                let mut end = i + 6;
                while end < bytes.len()
                    && (bytes[end].is_ascii_lowercase()
                        || bytes[end].is_ascii_digit()
                        || bytes[end] == b'_')
                {
                    end += 1;
                }
                let schema_ident = &line[start..end];
                let followed_by_dot = bytes.get(end) == Some(&b'.');
                let preceded_by_schema_kw = line[..start]
                    .to_ascii_uppercase()
                    .contains("SCHEMA");
                if schema_ident.len() > 6
                    && schema_ident != own_schema
                    && (followed_by_dot || preceded_by_schema_kw)
                {
                    violations.insert(schema_ident.to_owned());
                }
                i = end;
            } else {
                i += 1;
            }
        }
    }

    violations.into_iter().collect()
}

/// Extracts all `[component.<tag>]` tags declared in a `roc-forge.toml` file.
pub fn extract_roc_js_component_tags(toml_src: &str) -> BTreeSet<String> {
    toml_src
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let inner = line.strip_prefix("[component.")?.strip_suffix(']')?;
            let tag = inner.trim().trim_matches('"');
            (!tag.is_empty() && !tag.contains('.')).then(|| tag.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_scanner_detects_cross_slice_references_and_ignores_comments() {
        let ok_sql = "\
-- Never touch slice_other.table in comments!
CREATE SCHEMA IF NOT EXISTS slice_billing;
CREATE TABLE slice_billing.invoices (id TEXT PRIMARY KEY);
";
        assert!(find_cross_slice_sql_refs(ok_sql, "billing").is_empty());

        let bad_sql = "\
CREATE SCHEMA IF NOT EXISTS slice_billing;
SELECT * FROM slice_billing.invoices JOIN slice_trading_desk.orders ON true;
";
        let found = find_cross_slice_sql_refs(bad_sql, "billing");
        assert_eq!(found, vec!["slice_trading_desk".to_owned()]);
    }

    #[test]
    fn roc_js_toml_component_tag_extractor_parses_sections() {
        let src = r#"
[emit]
format = "js+dts"

[component.portico-billing-card]
module = "PorticoBillingCard"
dom = "shadow"

[component."portico-invoice-grid"]
module = "PorticoInvoiceGrid"
"#;
        let tags = extract_roc_js_component_tags(src);
        assert!(tags.contains("portico-billing-card"));
        assert!(tags.contains("portico-invoice-grid"));
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn sync_importmap_includes_portico_arrow_bus_entry() {
        use crate::planner::NavGroup;
        use portico_core::{CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag};

        let slice = SliceId::parse("markets").expect("valid slice");
        let tag = WidgetTag::parse("portico-markets-card").expect("valid tag");
        let manifest = templates::build_slice_manifest(
            &slice,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet::default(),
            CompositionPolicy::Fixed,
            NavGroup::Discover,
            false,
            Some((&tag, WidgetRuntime::RocWc, false, "PorticoMarketsCard")),
        );

        let files = plan_sync_from_manifests(&[&manifest]);
        let importmap = files
            .iter()
            .find(|f| f.rel_path == Path::new("portal-importmap.json"))
            .expect("portico sync must generate portal-importmap.json");
        for (specifier, target) in [
            ("@roc-forge/runtime", "/static/shared/roc-runtime.js"),
            ("@roc-forge/wc", "/static/shared/roc-web-component.js"),
            ("@portico/arrow-bus", "/static/shared/portico-arrow-bus.js"),
            ("@portico/hypermedia", "/static/shared/portico-hypermedia.js"),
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
                importmap.content.contains(&expected),
                "portal-importmap.json must map {specifier} to {target}"
            );
        }
    }

    #[test]
    fn verify_workspace_passes_with_framework_embedded_shared_assets_and_enforces_gen_budgets() {
        use crate::planner::{NavGroup, default_roles};
        use portico_core::{CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag};

        let root = std::env::temp_dir().join(format!(
            "portico-verify-embedded-shared-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let slice = SliceId::parse("catalog_overview").expect("valid slice");
        let tag = WidgetTag::parse("portico-catalog-overview-card").expect("valid tag");
        let manifest = templates::build_slice_manifest(
            &slice,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet::default(),
            CompositionPolicy::Composable,
            NavGroup::Discover,
            false,
            Some((&tag, WidgetRuntime::RocWc, false, "PorticoCatalogOverviewCard")),
        );
        let cedar = templates::render_cedar_policy(&slice, &default_roles(), false, &[]);

        let slice_dir = root.join("slices/catalog_overview");
        fs::create_dir_all(slice_dir.join("policies")).unwrap();
        fs::write(slice_dir.join("portico-slice.json"), manifest.to_json_pretty()).unwrap();
        fs::write(slice_dir.join("policies/catalog_overview.cedar"), cedar).unwrap();

        // 1. Framework-embedded mode: `static/shared/` is absent, `static/gen/` has a small widget.
        fs::create_dir_all(root.join("static/gen")).unwrap();
        fs::write(root.join("static/gen/CatalogCard.js"), "export const ok = 1;\n").unwrap();

        let report_no_shared = verify_workspace(&root).expect("verify_workspace");
        assert!(
            report_no_shared.is_ok(),
            "verify_workspace must pass when static/shared/ is absent: {report_no_shared}"
        );
        assert_eq!(report_no_shared.widget_bundles.len(), 1);
        assert_eq!(report_no_shared.widget_bundles[0].file_name, "CatalogCard.js");
        assert_eq!(report_no_shared.sri_assets.len(), 1);
        assert_eq!(report_no_shared.sri_assets[0].path, "/static/gen/CatalogCard.js");

        // 2. App-vendored `static/shared/apache-arrow.mjs` only (no framework .js files on disk).
        fs::create_dir_all(root.join("static/shared")).unwrap();
        fs::write(root.join("static/shared/apache-arrow.mjs"), "export const arrow = 1;\n").unwrap();

        let report_mjs_only = verify_workspace(&root).expect("verify_workspace");
        assert!(
            report_mjs_only.is_ok(),
            "verify_workspace must pass with app-vendored apache-arrow.mjs only: {report_mjs_only}"
        );
        assert_eq!(report_mjs_only.widget_bundles.len(), 1);
        assert_eq!(report_mjs_only.sri_assets.len(), 1);

        // 3. Oversized `static/gen/*.js` bundle still trips the strict budget gate.
        let over_budget_bytes =
            (usize::try_from(DEFAULT_WIDGET_BUDGET_KB).expect("budget KiB fits usize") + 1) * 1024;
        fs::write(
            root.join("static/gen/OversizedWidget.js"),
            vec![b'a'; over_budget_bytes],
        )
        .unwrap();

        let report_over = verify_workspace(&root).expect("verify_workspace");
        assert!(
            !report_over.is_ok(),
            "verify_workspace must fail when static/gen/*.js exceeds budget"
        );
        assert!(
            report_over
                .global_errors
                .iter()
                .any(|e| e.contains("OversizedWidget.js")),
            "expected budget violation for OversizedWidget.js, got: {:?}",
            report_over.global_errors
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compute_sri_manifest_produces_deterministic_sha256_base64_digests() {
        let missing_dir = std::env::temp_dir().join(format!(
            "portico-sri-missing-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&missing_dir);
        assert!(compute_sri_manifest(&missing_dir).is_empty());

        let static_dir = std::env::temp_dir().join(format!(
            "portico-sri-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&static_dir);
        fs::create_dir_all(static_dir.join("gen")).expect("create gen dir");
        fs::create_dir_all(static_dir.join("shared")).expect("create shared dir");

        // Write known test vectors + a non-JS file that must be ignored.
        fs::write(static_dir.join("gen/ZWidget.js"), b"abc").unwrap();
        fs::write(static_dir.join("gen/AWidget.js"), b"").unwrap();
        fs::write(static_dir.join("gen/AWidget.d.ts"), b"export {};").unwrap();
        fs::write(static_dir.join("shared/portico-i18n.js"), b"abc").unwrap();
        fs::write(static_dir.join("shared/ignore.css"), b"body{}").unwrap();

        let first = compute_sri_manifest(&static_dir);
        let second = compute_sri_manifest(&static_dir);
        assert_eq!(first, second, "SRI manifest computation must be deterministic");

        assert_eq!(first.len(), 3);
        assert_eq!(
            first[0],
            SriAssetEntry {
                path: "/static/gen/AWidget.js".to_owned(),
                bytes: 0,
                integrity: "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned(),
            }
        );
        assert_eq!(
            first[1],
            SriAssetEntry {
                path: "/static/gen/ZWidget.js".to_owned(),
                bytes: 3,
                integrity: "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=".to_owned(),
            }
        );
        assert_eq!(
            first[2],
            SriAssetEntry {
                path: "/static/shared/portico-i18n.js".to_owned(),
                bytes: 3,
                integrity: "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=".to_owned(),
            }
        );

        let _ = fs::remove_dir_all(&static_dir);
    }

    #[test]
    fn widget_bundle_budget_gate_passes_under_budget_and_handles_missing_dir() {
        let missing_dir = std::env::temp_dir().join(format!(
            "portico-budget-missing-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&missing_dir);
        let missing_report = check_widget_bundle_budgets(&missing_dir, 256 * 1024);
        assert!(missing_report.bundles.is_empty());
        assert!(missing_report.errors.is_empty());

        let gen_dir = std::env::temp_dir().join(format!(
            "portico-budget-pass-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&gen_dir);
        fs::create_dir_all(&gen_dir).expect("create temp static/gen");

        // Write two small JS bundles and a `.d.ts` file (which must be ignored).
        fs::write(gen_dir.join("SmallWidget.js"), "export const x = 1;\n   \n").unwrap();
        fs::write(gen_dir.join("ExactLimit.js"), vec![b'a'; 1024]).unwrap();
        fs::write(gen_dir.join("LargeTypes.d.ts"), vec![b'z'; 4096]).unwrap();

        let report = check_widget_bundle_budgets(&gen_dir, 1024);
        assert!(
            report.errors.is_empty(),
            "expected zero budget errors, got: {:?}",
            report.errors
        );
        assert_eq!(report.bundles.len(), 2);
        assert_eq!(report.bundles[0].file_name, "ExactLimit.js");
        assert_eq!(report.bundles[0].raw_bytes, 1024);
        assert_eq!(report.bundles[0].non_ws_bytes, 1024);
        assert!(report.bundles[0].within_budget());

        assert_eq!(report.bundles[1].file_name, "SmallWidget.js");
        assert_eq!(report.bundles[1].raw_bytes, 24);
        assert_eq!(report.bundles[1].non_ws_bytes, 15);
        assert!(report.bundles[1].within_budget());

        let _ = fs::remove_dir_all(&gen_dir);
    }

    #[test]
    fn widget_bundle_budget_gate_fails_with_actionable_error_when_over_budget() {
        let gen_dir = std::env::temp_dir().join(format!(
            "portico-budget-fail-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&gen_dir);
        fs::create_dir_all(&gen_dir).expect("create temp static/gen");

        fs::write(gen_dir.join("OkWidget.js"), vec![b'x'; 512]).unwrap();
        fs::write(gen_dir.join("BloatedWidget.js"), vec![b'y'; 2048]).unwrap();

        let report = check_widget_bundle_budgets(&gen_dir, 1024);
        assert_eq!(report.bundles.len(), 2);
        assert_eq!(report.errors.len(), 1);
        let err = &report.errors[0];
        assert!(
            err.contains("BloatedWidget.js"),
            "error must name offending widget: {err}"
        );
        assert!(
            err.contains("2.0 KiB"),
            "error must report actual size in KiB: {err}"
        );
        assert!(
            err.contains("1.0 KiB"),
            "error must report budget limit in KiB: {err}"
        );

        let bloated = report
            .bundles
            .iter()
            .find(|b| b.file_name == "BloatedWidget.js")
            .expect("BloatedWidget metric present");
        assert!(!bloated.within_budget());

        let ok = report
            .bundles
            .iter()
            .find(|b| b.file_name == "OkWidget.js")
            .expect("OkWidget metric present");
        assert!(ok.within_budget());

        let _ = fs::remove_dir_all(&gen_dir);
    }

    #[test]
    fn verify_workspace_catches_invalid_workflow_instance_seed_fixtures() {
        let root = std::env::temp_dir().join(format!(
            "portico-verify-bad-wf-instances-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("test-data/workflow-instances")).unwrap();

        let workflows_json = r#"{
  "definitions": [
    {
      "definition": {
        "id": "simple_ack",
        "version": 1,
        "owner_slice": "markets",
        "title": "Simple Ack",
        "description": "Test workflow",
        "entry_step": "ack_step",
        "start_form_schema_id": "start_form",
        "nodes": [
          {
            "kind": "acknowledgement",
            "id": "ack_step",
            "title": "Ack",
            "recipients": {
              "type": "single",
              "target": { "type": "role", "role": "data_consumer" }
            },
            "attestation_form_id": "ack_form",
            "next": "done"
          },
          { "kind": "terminal", "id": "done", "outcome": "completed" }
        ]
      },
      "form_schemas": {
        "start_form": {
          "id": "start_form",
          "title": "Start",
          "description": "Start",
          "fields": [
            {
              "key": "dataset",
              "label": "Dataset",
              "help_text": "",
              "required": true,
              "kind": { "type": "text", "min_len": 3, "max_len": 64, "multiline": false },
              "binding": { "write_to": "req.dataset" }
            }
          ]
        },
        "ack_form": {
          "id": "ack_form",
          "title": "Ack",
          "description": "Ack",
          "fields": [
            {
              "key": "attested",
              "label": "Attested",
              "help_text": "",
              "required": true,
              "kind": { "type": "attestation", "statement": "I attest." },
              "binding": { "write_to": "ack.attested" }
            }
          ]
        }
      }
    }
  ]
}"#;
        fs::write(root.join("test-data/workflows.json"), workflows_json).unwrap();

        let bad_instances = r#"{
  "persona": "data_consumer",
  "instances": [
    {
      "seed_id": "dup-seed",
      "def_id": "missing_def",
      "initiator_id": "bob",
      "scope": { "kind": "enterprise" },
      "initial_values": {},
      "initial_offset_secs": 60
    },
    {
      "seed_id": "dup-seed",
      "def_id": "simple_ack",
      "initiator_id": "bob",
      "scope": { "kind": "enterprise" },
      "initial_values": { "dataset": "x" },
      "initial_offset_secs": 60,
      "replay_steps": [
        {
          "step_id": "ack_step",
          "actor_id": "bob",
          "outcome": "approved",
          "values": { "attested": false }
        }
      ]
    }
  ]
}"#;
        fs::write(
            root.join("test-data/workflow-instances/broken.json"),
            bad_instances,
        )
        .unwrap();

        let report = check_workflow_definitions(&root.join("test-data/workflows.json"));
        assert_eq!(report.verified_count, 1);
        assert_eq!(report.instances_verified, 0);
        let joined = report.errors.join("\n");
        assert!(
            joined.contains("missing_def"),
            "expected unknown def_id error, got:\n{joined}"
        );
        assert!(
            joined.contains("duplicate seed_id 'dup-seed'"),
            "expected duplicate seed_id error, got:\n{joined}"
        );
        assert!(
            joined.contains("invalid start form 'start_form'"),
            "expected start form validation error, got:\n{joined}"
        );
        assert!(
            joined.contains("invalid outcome 'approved'"),
            "expected invalid replay outcome error, got:\n{joined}"
        );
        assert!(
            joined.contains("invalid form 'ack_form'"),
            "expected replay form attestation validation error, got:\n{joined}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_workspace_catches_dangling_edges_missing_forms_duplicate_branches_and_bad_sla() {
        use crate::planner::{NavGroup, default_roles};
        use portico_core::{CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag};

        let root = std::env::temp_dir().join(format!(
            "portico-verify-workflows-invalid-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let slice = SliceId::parse("access_requests").expect("valid slice");
        let tag = WidgetTag::parse("portico-access-requests-card").expect("valid tag");
        let manifest = templates::build_slice_manifest(
            &slice,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet::default(),
            CompositionPolicy::Fixed,
            NavGroup::Govern,
            false,
            Some((&tag, WidgetRuntime::RocWc, false, "PorticoAccessRequestsCard")),
        );
        let cedar = templates::render_cedar_policy(&slice, &default_roles(), false, &[]);

        let slice_dir = root.join("slices/access_requests");
        fs::create_dir_all(slice_dir.join("policies")).unwrap();
        fs::write(slice_dir.join("portico-slice.json"), manifest.to_json_pretty()).unwrap();
        fs::write(slice_dir.join("policies/access_requests.cedar"), cedar).unwrap();
        fs::create_dir_all(root.join("test-data")).unwrap();

        let bad_workflows_json = r#"{
  "schema_version": "1.0",
  "definitions": [
    {
      "definition": {
        "id": "broken_edge_wf",
        "version": 1,
        "owner_slice": "access_requests",
        "title": "Broken Edge",
        "description": "References a non-existent target step",
        "entry_step": "approve_step",
        "nodes": [
          {
            "kind": "approval",
            "id": "approve_step",
            "title": "Approve",
            "assignee": { "type": "role", "role": "data_owner" },
            "quorum": { "type": "any_one" },
            "sod": { "type": "none" },
            "form_schema_id": "review_form",
            "on_approve": "ghost_step",
            "on_reject": "done"
          },
          { "kind": "terminal", "id": "done", "outcome": "completed" }
        ]
      },
      "form_schemas": {
        "review_form": {
          "id": "review_form",
          "title": "Review",
          "description": "Review form",
          "fields": []
        }
      }
    },
    {
      "definition": {
        "id": "missing_form_wf",
        "version": 1,
        "owner_slice": "access_requests",
        "title": "Missing Form",
        "description": "References an unregistered form schema",
        "entry_step": "task_step",
        "nodes": [
          {
            "kind": "human_task",
            "id": "task_step",
            "title": "Review",
            "assignee": { "type": "role", "role": "data_steward" },
            "form_schema_id": "unknown_form",
            "next": "done"
          },
          { "kind": "terminal", "id": "done", "outcome": "completed" }
        ]
      },
      "form_schemas": {}
    },
    {
      "definition": {
        "id": "dup_branch_wf",
        "version": 1,
        "owner_slice": "access_requests",
        "title": "Duplicate Branch IDs",
        "description": "ParallelFork with duplicate branch_id",
        "entry_step": "fork_step",
        "nodes": [
          {
            "kind": "parallel_fork",
            "id": "fork_step",
            "branches": [
              { "branch_id": "same_branch", "entry_step": "done" },
              { "branch_id": "same_branch", "entry_step": "done" }
            ],
            "join_policy": { "type": "wait_all" },
            "join_next": "done"
          },
          { "kind": "terminal", "id": "done", "outcome": "completed" }
        ]
      },
      "form_schemas": {}
    },
    {
      "definition": {
        "id": "bad_sla_wf",
        "version": 1,
        "owner_slice": "access_requests",
        "title": "Non-monotonic SLA",
        "description": "SLA escalation tiers are not strictly increasing",
        "entry_step": "ack_step",
        "nodes": [
          {
            "kind": "acknowledgement",
            "id": "ack_step",
            "title": "Ack",
            "recipients": {
              "type": "single",
              "target": { "type": "role", "role": "data_consumer" }
            },
            "sla": {
              "reminder_after_secs": 300,
              "escalations": [
                {
                  "after_secs": 3600,
                  "escalate_to": { "type": "role", "role": "data_owner" },
                  "notify_message": "Tier 1"
                },
                {
                  "after_secs": 1800,
                  "escalate_to": { "type": "role", "role": "data_governor" },
                  "notify_message": "Tier 2 out of order"
                }
              ],
              "expire_after_secs": 7200,
              "on_expire": { "type": "auto_reject" }
            },
            "next": "done"
          },
          { "kind": "terminal", "id": "done", "outcome": "completed" }
        ]
      },
      "form_schemas": {}
    }
  ]
}"#;
        fs::write(root.join("test-data/workflows.json"), bad_workflows_json).unwrap();

        let report = verify_workspace(&root).expect("verify_workspace");
        assert!(
            !report.is_ok(),
            "verify_workspace must fail when workflows.json has broken definitions"
        );
        assert_eq!(report.workflows_verified, 0);
        assert_eq!(
            report.global_errors.len(),
            4,
            "expected 4 workflow violations, got: {:?}",
            report.global_errors
        );
        let joined = report.global_errors.join("\n");
        assert!(
            joined.contains("broken_edge_wf") && joined.contains("ghost_step"),
            "expected broken transition error, got:\n{joined}"
        );
        assert!(
            joined.contains("missing_form_wf") && joined.contains("unknown_form"),
            "expected missing form schema error, got:\n{joined}"
        );
        assert!(
            joined.contains("dup_branch_wf") && joined.contains("same_branch"),
            "expected duplicate parallel branch error, got:\n{joined}"
        );
        assert!(
            joined.contains("bad_sla_wf") && joined.contains("SLA"),
            "expected non-monotonic SLA error, got:\n{joined}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_emits_kustomize_helm_and_grafana_deterministically() {
        use crate::planner::NavGroup;
        use portico_core::{CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag};

        let catalog_slice = SliceId::parse("catalog_overview").expect("valid slice");
        let catalog_tag = WidgetTag::parse("portico-catalog-overview-card").expect("valid tag");
        let catalog_manifest = templates::build_slice_manifest(
            &catalog_slice,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet {
                postgres: true,
                valkey: true,
                kafka: false,
                qdrant: false,
            },
            CompositionPolicy::Composable,
            NavGroup::Discover,
            false,
            Some((&catalog_tag, WidgetRuntime::RocWc, false, "PorticoCatalogOverviewCard")),
        );

        let compliance_slice = SliceId::parse("compliance_audit").expect("valid slice");
        let compliance_tag = WidgetTag::parse("portico-compliance-audit-card").expect("valid tag");
        let compliance_manifest = templates::build_slice_manifest(
            &compliance_slice,
            SliceImpl::Rust,
            ServiceTransport::InProcess,
            ResourceSet {
                postgres: true,
                valkey: false,
                kafka: true,
                qdrant: true,
            },
            CompositionPolicy::Fixed,
            NavGroup::Govern,
            true,
            Some((&compliance_tag, WidgetRuntime::RocWc, true, "PorticoComplianceAuditCard")),
        );

        let forward = plan_sync_from_manifests(&[&catalog_manifest, &compliance_manifest]);
        let reversed = plan_sync_from_manifests(&[&compliance_manifest, &catalog_manifest]);
        assert_eq!(
            forward, reversed,
            "plan_sync_from_manifests must be 100% deterministic regardless of input ordering"
        );

        let find_file = |rel: &str| -> &PlannedFile {
            forward
                .iter()
                .find(|f| f.rel_path == Path::new(rel))
                .unwrap_or_else(|| panic!("expected synced file '{rel}'"))
        };

        // 1. Kustomize overlay & hardened Portal Deployment + Service
        let k8s_base = find_file("deploy/k8s/kustomization.yaml");
        assert!(k8s_base.content.contains("- network-policy.yaml"));

        let kustomization = find_file("deploy/kustomize/kustomization.yaml");
        assert!(kustomization.content.contains("kind: Kustomization"));
        assert!(kustomization.content.contains("- ../k8s"));
        assert!(kustomization.content.contains("- portal-deployment.yaml"));
        assert!(kustomization.content.contains("- portal-service.yaml"));

        let portal_deploy = find_file("deploy/kustomize/portal-deployment.yaml");
        for required in [
            "kind: Deployment",
            "runAsNonRoot: true",
            "readOnlyRootFilesystem: true",
            "allowPrivilegeEscalation: false",
            "startupProbe:",
            "readinessProbe:",
            "livenessProbe:",
            "path: /healthz",
            "prometheus.io/scrape: \"true\"",
            "prometheus.io/port: \"3040\"",
            "prometheus.io/path: \"/metrics\"",
            "containerPort: 3040",
            "name: DATABASE_URL",
            "name: VALKEY_URL",
            "name: QDRANT_URL",
            "name: REDPANDA_HTTP_URL",
            "name: PORTICO_STRICT_BACKENDS",
        ] {
            assert!(
                portal_deploy.content.contains(required),
                "portal-deployment.yaml missing '{required}'"
            );
        }
        assert!(
            !portal_deploy.content.contains("PORTICO_POSTGRES_ENABLED"),
            "portal-deployment.yaml must not emit dead PORTICO_*_ENABLED flags"
        );

        let portal_svc = find_file("deploy/kustomize/portal-service.yaml");
        for required in [
            "kind: Service",
            "prometheus.io/scrape: \"true\"",
            "prometheus.io/port: \"3040\"",
            "prometheus.io/path: \"/metrics\"",
            "port: 3040",
        ] {
            assert!(
                portal_svc.content.contains(required),
                "portal-service.yaml missing '{required}'"
            );
        }

        // 2. Helm chart
        let chart = find_file("deploy/helm/portico-portal/Chart.yaml");
        for required in [
            "apiVersion: v2",
            "name: portico-portal",
            "version: 0.1.0",
            "appVersion: \"2.5.0\"",
        ] {
            assert!(chart.content.contains(required), "Chart.yaml missing '{required}'");
        }

        let values = find_file("deploy/helm/portico-portal/values.yaml");
        for required in [
            "replicaCount: 2",
            "port: 3040",
            "DATABASE_URL: \"postgres://portico_kernel:CHANGE_ME_DEV@portico-pg-rw:5432/portico_portal\"",
            "VALKEY_URL: \"redis://portico_kernel:CHANGE_ME_DEV@portico-valkey:6379\"",
            "QDRANT_URL: \"http://portico-qdrant:6333\"",
            "REDPANDA_HTTP_URL: \"http://portico-bridge-bridge-service:8080\"",
            "PORTICO_STRICT_BACKENDS: \"false\"",
            "remoteSlices: []",
            "path: \"/metrics\"",
        ] {
            assert!(values.content.contains(required), "values.yaml missing '{required}'");
        }
        assert!(
            !values.content.contains("PORTICO_POSTGRES_ENABLED"),
            "values.yaml must not emit dead PORTICO_*_ENABLED flags"
        );

        // 3. Valkey ACL includes portico_kernel
        let valkey_acl = find_file("deploy/valkey-acl.conf");
        assert!(
            valkey_acl
                .content
                .contains("user portico_kernel on >CHANGE_ME_DEV ~portico:* +@read +@write +@keyspace +@pubsub"),
            "valkey-acl.conf must define portico_kernel user"
        );

        // 4. Strimzi v1 CRDs include KafkaBridge, DNS-1123 KafkaTopic metadata.name + spec.topicName, replicas: 1
        let strimzi = find_file("deploy/strimzi/kafka-resources.yaml");
        assert!(
            !strimzi.content.contains("kafka.strimzi.io/v1beta2"),
            "Strimzi manifests must not use removed v1beta2 API version"
        );
        assert!(strimzi.content.contains("kind: KafkaBridge"));
        assert!(strimzi.content.contains("apiVersion: kafka.strimzi.io/v1"));
        assert!(strimzi.content.contains("replicas: 1"));
        assert!(strimzi.content.contains("name: portico.compliance-audit.updated.v1"));
        assert!(strimzi.content.contains("topicName: portico.compliance_audit.updated.v1"));

        let helm_deploy = find_file("deploy/helm/portico-portal/templates/deployment.yaml");
        assert!(helm_deploy.content.contains("{{ .Values.replicaCount }}"));
        assert!(helm_deploy.content.contains("{{ .Values.service.port }}"));
        assert!(helm_deploy.content.contains("{{ .Values.securityContext.runAsNonRoot }}"));
        assert!(helm_deploy.content.contains("{{ .Values.securityContext.readOnlyRootFilesystem }}"));
        assert!(helm_deploy.content.contains("{{ .Values.securityContext.allowPrivilegeEscalation }}"));

        let helm_svc = find_file("deploy/helm/portico-portal/templates/service.yaml");
        assert!(helm_svc.content.contains("{{ .Values.service.type }}"));
        assert!(helm_svc.content.contains("{{ .Values.service.port }}"));

        let helm_netpol = find_file("deploy/helm/portico-portal/templates/networkpolicies.yaml");
        assert!(helm_netpol.content.contains("{{- if .Values.networkPolicies.enabled }}"));
        assert!(helm_netpol.content.contains("{{- range .Values.networkPolicies.slices }}"));

        // 3. Grafana dashboard file is emitted
        let _dashboard = find_file("deploy/grafana/portico-portal-dashboard.json");
    }

    #[test]
    fn sync_grafana_dashboard_parses_and_wires_all_portal_metrics() {
        use crate::planner::NavGroup;
        use portico_core::{CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag};

        let slice = SliceId::parse("governance_ops").expect("valid slice");
        let tag = WidgetTag::parse("portico-governance-ops-card").expect("valid tag");
        let manifest = templates::build_slice_manifest(
            &slice,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet::default(),
            CompositionPolicy::Fixed,
            NavGroup::Govern,
            false,
            Some((&tag, WidgetRuntime::RocWc, false, "PorticoGovernanceOpsCard")),
        );

        let files = plan_sync_from_manifests(&[&manifest]);
        let dashboard_file = files
            .iter()
            .find(|f| f.rel_path == Path::new("deploy/grafana/portico-portal-dashboard.json"))
            .expect("portico sync must generate deploy/grafana/portico-portal-dashboard.json");

        let parsed = JsonValue::parse(&dashboard_file.content)
            .expect("Grafana dashboard must parse cleanly via portico_core::json::JsonValue::parse");
        let root = parsed
            .as_object()
            .expect("Grafana dashboard root must be a JSON object");

        assert_eq!(
            root.get("schemaVersion").and_then(JsonValue::as_u64),
            Some(39)
        );
        assert_eq!(
            root.get("uid").and_then(JsonValue::as_str),
            Some("portico-portal-ops")
        );
        assert_eq!(
            root.get("title").and_then(JsonValue::as_str),
            Some("Portico Portal — Topology 2.5 Operations & Workflow SLAs")
        );

        let panels = root
            .get("panels")
            .and_then(JsonValue::as_array)
            .expect("dashboard must contain panels array");
        assert!(panels.len() >= 5, "expected at least 5 operational panels");

        let all_exprs: Vec<&str> = panels
            .iter()
            .filter_map(JsonValue::as_object)
            .filter_map(|p| p.get("targets").and_then(JsonValue::as_array))
            .flatten()
            .filter_map(JsonValue::as_object)
            .filter_map(|t| t.get("expr").and_then(JsonValue::as_str))
            .collect();

        for metric in [
            "portico_workflow_sla_attainment_pct",
            "portico_workflow_open_tasks",
            "portico_workflow_escalations_total",
            "portico_workflow_pending_timers",
            "portico_workflow_completed_cycle_secs_avg",
            "portico_workflow_definitions_total",
            "portico_workflow_instances_total",
            "portico_widget_mount_count",
            "portico_widget_mount_duration_ms_sum",
            "portico_widget_rum_events_total",
            "portico_slot_health_status",
            "portico_slot_unhealthy_active",
            "portico_slot_state_transitions_total",
            "portico_audit_records_total",
            "portico_portal_audit_records_total",
            "portico_contracts_active_total",
            "portico_contracts_cedar_drift_total",
            "portico_dq_score_avg",
            "portico_marketplace_subscriptions_total",
            "portico_cube_l1_hits_total",
            "portico_cube_l2_rollup_hits_total",
            "portico_cube_live_fallbacks_total",
            "portico_cube_stale_swr_serves_total",
            "portico_flight_active_streams",
            "portico_flight_query_queue_depth",
            "portico_datafusion_memory_pool_utilization_ratio",
            "portico_cubesql_active_connections",
            "portico_cube_refresh_pending_partitions",
            "portico_xmla_requests_total",
            "portico_uc_metric_views_total",
            "portico_uc_metric_views_drifted",
        ] {
            assert!(
                all_exprs.iter().any(|expr| expr.contains(metric)),
                "Grafana dashboard panels must wire Prometheus metric '{metric}'; got exprs: {all_exprs:?}"
            );
        }
    }

    #[test]
    fn sync_remote_slices_generate_kustomize_manifests_and_helm_values() {
        use crate::planner::NavGroup;
        use portico_core::{CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag};

        let in_proc_id = SliceId::parse("catalog_overview").expect("valid slice");
        let in_proc_tag = WidgetTag::parse("portico-catalog-overview-card").expect("valid tag");
        let in_proc = templates::build_slice_manifest(
            &in_proc_id,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet::default(),
            CompositionPolicy::Composable,
            NavGroup::Discover,
            false,
            Some((&in_proc_tag, WidgetRuntime::RocWc, false, "PorticoCatalogOverviewCard")),
        );

        let billing_id = SliceId::parse("billing_ledger").expect("valid slice");
        let billing_tag = WidgetTag::parse("portico-billing-ledger-card").expect("valid tag");
        let mut billing = templates::build_slice_manifest(
            &billing_id,
            SliceImpl::Rust,
            ServiceTransport::ConnectRpc,
            ResourceSet {
                postgres: true,
                valkey: false,
                kafka: true,
                qdrant: false,
            },
            CompositionPolicy::Fixed,
            NavGroup::Operate,
            true,
            Some((&billing_tag, WidgetRuntime::RocWc, true, "PorticoBillingLedgerCard")),
        );
        billing.service.upstream = Some("http://billing-ledger-svc.internal:9095".to_owned());

        let analytics_id = SliceId::parse("analytics_slot").expect("valid slice");
        let analytics_tag = WidgetTag::parse("portico-render-slot").expect("valid tag");
        let mut analytics = templates::build_slice_manifest(
            &analytics_id,
            SliceImpl::Node,
            ServiceTransport::Http,
            ResourceSet::default(),
            CompositionPolicy::Fixed,
            NavGroup::Discover,
            false,
            Some((&analytics_tag, WidgetRuntime::RenderSlot, true, "AnalyticsSlot")),
        );
        analytics.service.upstream = Some("http://analytics-slot-svc.internal:4044".to_owned());

        let files = plan_sync_from_manifests(&[&in_proc, &billing, &analytics]);

        // In-process slice must NOT emit a remote Kustomize slice manifest.
        assert!(
            !files
                .iter()
                .any(|f| f.rel_path == Path::new("deploy/kustomize/slice-catalog-overview.yaml")),
            "in-process slice must not emit a remote Kustomize manifest"
        );

        let kustomization = files
            .iter()
            .find(|f| f.rel_path == Path::new("deploy/kustomize/kustomization.yaml"))
            .expect("kustomization.yaml present");
        assert!(kustomization.content.contains("- slice-analytics-slot.yaml"));
        assert!(kustomization.content.contains("- slice-billing-ledger.yaml"));
        assert!(!kustomization.content.contains("slice-catalog-overview.yaml"));

        let billing_k8s = files
            .iter()
            .find(|f| f.rel_path == Path::new("deploy/kustomize/slice-billing-ledger.yaml"))
            .expect("remote billing_ledger Kustomize manifest present");
        for required in [
            "kind: Deployment",
            "kind: Service",
            "name: portico-slice-billing-ledger",
            "name: billing-ledger-svc",
            "portico.io/slice: billing_ledger",
            "portico.io/transport: connect",
            "containerPort: 9095",
            "port: 9095",
            "runAsNonRoot: true",
            "readOnlyRootFilesystem: true",
            "allowPrivilegeEscalation: false",
        ] {
            assert!(
                billing_k8s.content.contains(required),
                "slice-billing-ledger.yaml missing '{required}'"
            );
        }

        let analytics_k8s = files
            .iter()
            .find(|f| f.rel_path == Path::new("deploy/kustomize/slice-analytics-slot.yaml"))
            .expect("remote analytics_slot Kustomize manifest present");
        assert!(analytics_k8s.content.contains("name: analytics-slot-svc"));
        assert!(analytics_k8s.content.contains("containerPort: 4044"));
        assert!(analytics_k8s.content.contains("portico.io/implementation: node"));

        let helm_values = files
            .iter()
            .find(|f| f.rel_path == Path::new("deploy/helm/portico-portal/values.yaml"))
            .expect("Helm values.yaml present");
        let (_, remote_section) = helm_values
            .content
            .split_once("remoteSlices:")
            .expect("values.yaml must contain remoteSlices section");
        assert!(remote_section.contains("id: analytics_slot"));
        assert!(remote_section.contains("serviceName: analytics-slot-svc"));
        assert!(remote_section.contains("port: 4044"));
        assert!(remote_section.contains("id: billing_ledger"));
        assert!(remote_section.contains("serviceName: billing-ledger-svc"));
        assert!(remote_section.contains("port: 9095"));
        assert!(remote_section.contains("transport: connect"));
        assert!(
            !remote_section.contains("catalog_overview"),
            "in-process slice must not appear under remoteSlices"
        );
    }

    fn split_yaml_documents(content: &str) -> Vec<String> {
        let mut docs = Vec::new();
        let mut current = Vec::new();
        for line in content.lines() {
            if line.trim() == "---" {
                let block = current.join("\n");
                if block.lines().any(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with('#')
                }) {
                    docs.push(block);
                }
                current.clear();
            } else {
                current.push(line);
            }
        }
        let tail = current.join("\n");
        if tail.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        }) {
            docs.push(tail);
        }
        docs
    }

    #[test]
    fn all_generated_yaml_manifests_parse_cleanly_with_valid_nesting_and_strimzi_v1() {
        use crate::planner::{DeploySet, NavGroup};
        use portico_core::{
            CompositionPolicy, ServiceTransport, SliceId, SliceImpl, WidgetTag,
            yaml::parse_yaml,
        };

        let catalog_id = SliceId::parse("data_catalog").expect("valid slice");
        let catalog_tag = WidgetTag::parse("portico-data-catalog-card").expect("valid tag");
        let catalog = templates::build_slice_manifest(
            &catalog_id,
            SliceImpl::Roc,
            ServiceTransport::InProcess,
            ResourceSet {
                postgres: true,
                valkey: true,
                kafka: true,
                qdrant: true,
            },
            CompositionPolicy::Composable,
            NavGroup::Discover,
            false,
            Some((&catalog_tag, WidgetRuntime::RocWc, false, "PorticoDataCatalogCard")),
        );

        let remote_id = SliceId::parse("trades_10m").expect("valid slice");
        let remote_tag = WidgetTag::parse("portico-trades-10m-card").expect("valid tag");
        let mut remote = templates::build_slice_manifest(
            &remote_id,
            SliceImpl::Rust,
            ServiceTransport::Http,
            ResourceSet::default(),
            CompositionPolicy::Fixed,
            NavGroup::Operate,
            false,
            Some((&remote_tag, WidgetRuntime::RocWc, true, "PorticoTrades10mCard")),
        );
        remote.service.upstream = Some("http://trades-10m-svc:4041".to_owned());

        let planned = plan_sync_from_manifests(&[&catalog, &remote]);

        let mut parsed_yaml_files = 0usize;
        for file in &planned {
            let rel = file.rel_path.to_string_lossy();
            let is_yaml = rel.ends_with(".yaml") || rel.ends_with(".yml");
            // Skip Helm Go templates (validated via `helm template`), parse all concrete YAML files.
            if !is_yaml || rel.contains("/templates/") {
                continue;
            }
            parsed_yaml_files += 1;
            let docs = split_yaml_documents(&file.content);
            assert!(
                !docs.is_empty(),
                "expected at least one YAML document in {rel}"
            );
            for (idx, doc) in docs.iter().enumerate() {
                let val = parse_yaml(doc).unwrap_or_else(|err| {
                    panic!("invalid YAML in {rel} (doc #{idx}): {err}\n---\n{doc}")
                });
                let obj = val
                    .as_object()
                    .unwrap_or_else(|| panic!("{rel} doc #{idx} must parse as a YAML mapping"));

                if rel == "deploy/strimzi/kafka-resources.yaml" {
                    let api_version = obj
                        .get("apiVersion")
                        .and_then(JsonValue::as_str)
                        .expect("Strimzi doc apiVersion");
                    assert_eq!(api_version, "kafka.strimzi.io/v1");
                    let kind = obj
                        .get("kind")
                        .and_then(JsonValue::as_str)
                        .expect("Strimzi doc kind");
                    let meta_name = obj
                        .get("metadata")
                        .and_then(JsonValue::as_object)
                        .and_then(|m| m.get("name"))
                        .and_then(JsonValue::as_str)
                        .expect("Strimzi metadata.name");
                    assert!(
                        !meta_name.contains('_'),
                        "Kubernetes metadata.name '{meta_name}' must be RFC-1123 compliant (no underscores)"
                    );
                    if kind == "KafkaTopic" {
                        let spec = obj
                            .get("spec")
                            .and_then(JsonValue::as_object)
                            .expect("KafkaTopic spec");
                        assert!(
                            spec.get("topicName").and_then(JsonValue::as_str).is_some(),
                            "KafkaTopic '{meta_name}' must carry spec.topicName"
                        );
                        assert_eq!(spec.get("replicas").and_then(JsonValue::as_u64), Some(1));
                    }
                } else if rel == "deploy/kustomize/portal-deployment.yaml" {
                    let containers = obj
                        .get("spec")
                        .and_then(JsonValue::as_object)
                        .and_then(|s| s.get("template"))
                        .and_then(JsonValue::as_object)
                        .and_then(|t| t.get("spec"))
                        .and_then(JsonValue::as_object)
                        .and_then(|s| s.get("containers"))
                        .and_then(JsonValue::as_array)
                        .expect("portal Deployment must have nested spec.template.spec.containers");
                    let c0 = containers[0].as_object().expect("first container object");
                    assert!(c0.get("startupProbe").is_some(), "missing startupProbe");
                    let env_names: Vec<&str> = c0
                        .get("env")
                        .and_then(JsonValue::as_array)
                        .expect("container env array")
                        .iter()
                        .filter_map(JsonValue::as_object)
                        .filter_map(|e| e.get("name").and_then(JsonValue::as_str))
                        .collect();
                    for expected in [
                        "DATABASE_URL",
                        "VALKEY_URL",
                        "QDRANT_URL",
                        "REDPANDA_HTTP_URL",
                        "PORTICO_STRICT_BACKENDS",
                        "PORTICO_UPSTREAM_TRADES_10M",
                    ] {
                        assert!(
                            env_names.contains(&expected),
                            "portal Deployment missing env var '{expected}'; got: {env_names:?}"
                        );
                    }
                } else if rel == "docker-compose.dev.yml" {
                    let services = obj
                        .get("services")
                        .and_then(JsonValue::as_object)
                        .expect("compose must have nested services mapping");
                    assert!(services.contains_key("postgres"));
                    assert!(services.contains_key("valkey"));
                    assert!(services.contains_key("redpanda"));
                    assert!(services.contains_key("qdrant"));
                }
            }
        }
        assert!(
            parsed_yaml_files >= 7,
            "expected at least 7 generated YAML files to be parsed, got {parsed_yaml_files}"
        );

        // Also validate standalone slice scaffolding templates in `templates.rs`.
        let standalone_yamls = [
            ("k8s_deployment", templates::render_k8s_deployment("data-catalog", &catalog_id)),
            ("k8s_mtls", templates::render_k8s_mtls_policy("data-catalog", &catalog_id)),
            ("strimzi_slice", templates::render_strimzi_resources_for_slice(&catalog_id)),
            ("otel", templates::render_otel_monitor("data-catalog", &catalog_id)),
            ("keda", templates::render_keda_scaled_object("data-catalog", &catalog_id)),
            (
                "kustomization",
                templates::render_kustomization(DeploySet {
                    k8s: true,
                    mtls: true,
                    otel: true,
                    keda: true,
                    strimzi: true,
                }),
            ),
            ("helm_chart", templates::render_helm_chart("data-catalog")),
            (
                "helm_values",
                templates::render_helm_values("data-catalog", &catalog_id, DeploySet::default()),
            ),
        ];
        for (label, content) in standalone_yamls {
            let docs = split_yaml_documents(&content);
            assert!(!docs.is_empty(), "{label} emitted zero YAML documents");
            for (idx, doc) in docs.iter().enumerate() {
                let val = parse_yaml(doc).unwrap_or_else(|err| {
                    panic!("standalone template '{label}' doc #{idx} invalid YAML: {err}\n---\n{doc}")
                });
                assert!(
                    val.as_object().is_some(),
                    "standalone template '{label}' doc #{idx} must parse as YAML mapping"
                );
            }
        }
    }

}
