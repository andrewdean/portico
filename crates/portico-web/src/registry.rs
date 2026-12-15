use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use portico_core::{
    CapabilityManifest, CedarEvaluator, DatasetId, NavItemSpec, PolicySet, RevocationStore,
    RoleRegistry, WidgetSpec,
};

use crate::principal::ResolvedPrincipal;

fn slice_sort_key<'a>(dir_name: &'a str, preferred_order: &[&str]) -> (usize, &'a str) {
    let rank = preferred_order
        .iter()
        .position(|&known| known == dir_name)
        .unwrap_or(usize::MAX);
    (rank, dir_name)
}

#[derive(Debug, Clone)]
pub struct LoadedSlice {
    pub manifest: CapabilityManifest,
    pub policy_count: usize,
    pub raw_cedar: String,
}

#[derive(Debug, Clone)]
pub struct SliceRegistry {
    pub slices: Vec<LoadedSlice>,
    pub evaluator: CedarEvaluator,
}

#[derive(Debug, Clone)]
pub struct NavGroup {
    pub name: String,
    pub items: Vec<NavItemSpec>,
}

#[derive(Debug, Clone)]
pub struct CatalogWidget {
    pub slice_id: String,
    pub spec: WidgetSpec,
}

impl SliceRegistry {
    /// Creates an empty registry with default `Portico` roles and zero slices.
    pub fn empty() -> Self {
        Self {
            slices: Vec::new(),
            evaluator: CedarEvaluator::new(PolicySet::default(), RoleRegistry::default_portico()),
        }
    }

    /// Dynamically discovers and loads all `slices/*/portico-slice.json` manifests and `.cedar`
    /// policies under `root` in alphabetical order, panicking fast if any slice violates
    /// `portico-core` storage, topic, or Cedar namespace isolation.
    pub fn load_from_dir(root: &Path) -> Self {
        Self::load_from_dir_with_order(root, &[])
    }

    /// Dynamically discovers and loads all `slices/*/portico-slice.json` manifests and `.cedar`
    /// policies under `root`, placing slices listed in `preferred_order` first and remaining slices
    /// alphabetically after them.
    pub fn load_from_dir_with_order(root: &Path, preferred_order: &[&str]) -> Self {
        let slices_root = root.join("slices");
        let mut slice_dirs: Vec<(String, std::path::PathBuf)> = fs::read_dir(&slices_root)
            .unwrap_or_else(|err| {
                panic!("failed to scan slices dir {}: {err}", slices_root.display())
            })
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                if path.is_dir() && path.join("portico-slice.json").is_file() {
                    let name = path.file_name()?.to_string_lossy().into_owned();
                    Some((name, path))
                } else {
                    None
                }
            })
            .collect();
        slice_dirs.sort_by(|(a, _), (b, _)| {
            slice_sort_key(a, preferred_order).cmp(&slice_sort_key(b, preferred_order))
        });

        let mut loaded = Vec::with_capacity(slice_dirs.len());
        let mut merged_policies = PolicySet::default();

        for (_dir_name, slice_dir) in slice_dirs {
            let manifest_path = slice_dir.join("portico-slice.json");
            let raw_manifest = fs::read_to_string(&manifest_path).unwrap_or_else(|err| {
                panic!(
                    "failed to read slice manifest {}: {err}",
                    manifest_path.display()
                )
            });

            let manifest = CapabilityManifest::from_json(&raw_manifest).unwrap_or_else(|err| {
                panic!(
                    "invalid slice manifest {}: {err}",
                    manifest_path.display()
                )
            });

            let violations = manifest.validate_manifest();
            assert!(
                violations.is_empty(),
                "slice '{}' failed portico-core manifest fitness check: {:?}",
                manifest.id,
                violations
            );

            let cedar_path = slice_dir.join(&manifest.security.cedar_policies);
            let raw_cedar = fs::read_to_string(&cedar_path).unwrap_or_else(|err| {
                panic!(
                    "failed to read Cedar policy {}: {err}",
                    cedar_path.display()
                )
            });

            let policy_set = PolicySet::parse(&raw_cedar).unwrap_or_else(|err| {
                panic!("Cedar parse error in {}: {err}", cedar_path.display())
            });

            policy_set
                .validate_slice_namespace(&manifest.id)
                .unwrap_or_else(|err| {
                    panic!(
                        "slice '{}' failed Cedar namespace isolation check: {err}",
                        manifest.id
                    )
                });

            let policy_count = policy_set.policies().len();
            merged_policies = merged_policies.merge(&policy_set);
            let mut manifest = manifest;
            let env_key = format!(
                "PORTICO_UPSTREAM_{}",
                manifest.id.as_str().to_ascii_uppercase()
            );
            if let Ok(upstream_override) = std::env::var(&env_key)
                && !upstream_override.trim().is_empty()
            {
                manifest.service.upstream = Some(upstream_override.trim().to_owned());
            }
            loaded.push(LoadedSlice {
                manifest,
                policy_count,
                raw_cedar,
            });
        }

        let evaluator = CedarEvaluator::new(merged_policies, RoleRegistry::default_portico());
        Self {
            slices: loaded,
            evaluator,
        }
    }

    fn is_authorized_for_actions_with(
        evaluator: &CedarEvaluator,
        resolved: &ResolvedPrincipal,
        actions: &[portico_core::ActionName],
        dataset: &DatasetId,
        revocations: &RevocationStore,
    ) -> bool {
        let epoch = revocations.current_epoch();
        if revocations
            .check(epoch, resolved.principal.delegation_id())
            .is_err()
        {
            return false;
        }
        actions.iter().all(|action| {
            evaluator
                .evaluate(
                    &resolved.principal,
                    &resolved.subject_roles,
                    &resolved.agent_roles,
                    action,
                    dataset,
                    &[],
                    false,
                )
                .allowed
        })
    }

    /// Dynamically assembles `.side-nav` groups using an explicit live `CedarEvaluator`.
    pub fn side_nav_for_with(
        &self,
        evaluator: &CedarEvaluator,
        resolved: &ResolvedPrincipal,
        _revocations: &RevocationStore,
    ) -> Vec<NavGroup> {
        let mut groups: BTreeMap<(u32, String), Vec<NavItemSpec>> = BTreeMap::new();

        for slice in &self.slices {
            let slice_dataset = DatasetId::parse(format!("{}.nav", slice.manifest.id.as_str()))
                .expect("valid slice-scoped nav dataset");
            for item in &slice.manifest.navigation.side_nav {
                let allowed = item.require.iter().all(|action| {
                    evaluator
                        .evaluate(
                            &resolved.principal,
                            &resolved.subject_roles,
                            &resolved.agent_roles,
                            action,
                            &slice_dataset,
                            &[],
                            false,
                        )
                        .allowed
                });
                if allowed {
                    groups
                        .entry((item.group_order, item.group.clone()))
                        .or_default()
                        .push(item.clone());
                }
            }
        }

        // Core Platform Kernel Governance consoles (`/ops`, `/policies`, `/agents`),
        // gated on `Action::ViewAudit`.
        let audit_ds = DatasetId::parse("portico.audit").expect("valid dataset");
        let audit_action = portico_core::ActionName::parse("Action::ViewAudit").expect("valid action");
        if evaluator
            .evaluate(
                &resolved.principal,
                &resolved.subject_roles,
                &resolved.agent_roles,
                &audit_action,
                &audit_ds,
                &[],
                false,
            )
            .allowed
        {
            let trust = groups.entry((20, "Trust".to_owned())).or_default();
            trust.push(NavItemSpec {
                id: "ops".to_owned(),
                label: "Live Ops & JWKS".to_owned(),
                path: portico_core::RoutePattern::parse("/ops").expect("valid route"),
                icon: "activity".to_owned(),
                group: "Trust".to_owned(),
                group_order: 20,
                order: 20,
                badge_topic: None,
                require: vec![audit_action.clone()],
            });
            trust.push(NavItemSpec {
                id: "policies".to_owned(),
                label: "Cedar Policies".to_owned(),
                path: portico_core::RoutePattern::parse("/policies").expect("valid route"),
                icon: "lock".to_owned(),
                group: "Trust".to_owned(),
                group_order: 20,
                order: 30,
                badge_topic: None,
                require: vec![audit_action.clone()],
            });
            trust.push(NavItemSpec {
                id: "agents".to_owned(),
                label: "Agents & MCP".to_owned(),
                path: portico_core::RoutePattern::parse("/agents").expect("valid route"),
                icon: "cpu".to_owned(),
                group: "Trust".to_owned(),
                group_order: 20,
                order: 40,
                badge_topic: None,
                require: vec![audit_action],
            });
        }

        groups
            .into_iter()
            .map(|((_order, name), mut items)| {
                items.sort_by_key(|item| item.order);
                NavGroup { name, items }
            })
            .collect()
    }

    /// Dynamically assembles top-bar navigation links using an explicit live `CedarEvaluator`.
    pub fn top_nav_for_with(
        &self,
        evaluator: &CedarEvaluator,
        resolved: &ResolvedPrincipal,
        _revocations: &RevocationStore,
    ) -> Vec<NavItemSpec> {
        let mut items: Vec<NavItemSpec> = self
            .slices
            .iter()
            .flat_map(|slice| {
                let slice_dataset =
                    DatasetId::parse(format!("{}.nav", slice.manifest.id.as_str()))
                        .expect("valid slice-scoped nav dataset");
                slice
                    .manifest
                    .navigation
                    .top_nav
                    .iter()
                    .filter(move |item| {
                        item.require.iter().all(|action| {
                            evaluator
                                .evaluate(
                                    &resolved.principal,
                                    &resolved.subject_roles,
                                    &resolved.agent_roles,
                                    action,
                                    &slice_dataset,
                                    &[],
                                    false,
                                )
                                .allowed
                        })
                    })
                    .cloned()
            })
            .collect();
        items.sort_by_key(|item| (item.group_order, item.order));
        items
    }

    /// Returns the Cedar-filtered widget catalog available to mount on the Composable Canvas.
    pub fn widget_catalog_for(
        &self,
        resolved: &ResolvedPrincipal,
        revocations: &RevocationStore,
    ) -> Vec<CatalogWidget> {
        self.widget_catalog_for_with(&self.evaluator, resolved, revocations)
    }

    /// Returns the Cedar-filtered widget catalog using an explicit live `CedarEvaluator`.
    pub fn widget_catalog_for_with(
        &self,
        evaluator: &CedarEvaluator,
        resolved: &ResolvedPrincipal,
        revocations: &RevocationStore,
    ) -> Vec<CatalogWidget> {
        self.slices
            .iter()
            .flat_map(move |slice| {
                let slice_id = slice.manifest.id.as_str().to_owned();
                let slice_dataset = DatasetId::parse(format!("{slice_id}.catalog"))
                    .expect("valid slice-scoped catalog dataset");
                slice
                    .manifest
                    .widgets
                    .iter()
                    .filter(move |widget| {
                        Self::is_authorized_for_actions_with(
                            evaluator,
                            resolved,
                            &widget.require,
                            &slice_dataset,
                            revocations,
                        )
                    })
                    .map(move |widget| CatalogWidget {
                        slice_id: slice_id.clone(),
                        spec: widget.clone(),
                    })
            })
            .collect()
    }

    /// Finds a widget specification across all loaded slices by widget ID.
    pub fn find_widget(&self, widget_id: &str) -> Option<CatalogWidget> {
        self.slices.iter().find_map(|slice| {
            slice
                .manifest
                .widgets
                .iter()
                .find(|w| w.id == widget_id)
                .map(|spec| CatalogWidget {
                    slice_id: slice.manifest.id.as_str().to_owned(),
                    spec: spec.clone(),
                })
        })
    }

    /// Registers an additional slice manifest and Cedar policy dynamically (useful in tests and plugins).
    pub fn register_dynamic_slice(&mut self, manifest_json: &str, raw_cedar: &str) {
        let manifest = CapabilityManifest::from_json(manifest_json)
            .expect("valid dynamic slice manifest JSON");
        let violations = manifest.validate_manifest();
        assert!(
            violations.is_empty(),
            "dynamic slice '{}' manifest violations: {violations:?}",
            manifest.id
        );
        let parsed = PolicySet::parse(raw_cedar).expect("valid dynamic slice Cedar");
        let policy_count = parsed.policies().len();
        self.slices.push(LoadedSlice {
            manifest,
            policy_count,
            raw_cedar: raw_cedar.to_owned(),
        });
        let mut combined = PolicySet::default();
        for slice in &self.slices {
            let ps = PolicySet::parse(&slice.raw_cedar).expect("valid stored Cedar");
            combined = combined.merge(&ps);
        }
        self.evaluator = CedarEvaluator::new(combined, RoleRegistry::default_portico());
    }
}
