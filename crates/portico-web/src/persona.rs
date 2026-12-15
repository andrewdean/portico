//! Brand-neutral Persona Landing Page ADTs and role-entitled persona resolution.
//!
//! Domain portals implement [`crate::PortalExtension::persona_experiences`] and
//! [`crate::PortalExtension::build_persona_experience`] to compose rich, role-aware
//! landing pages using declarative section specifications ([`PersonaSectionSpec`]).
//! The framework automatically handles:
//! - Transitive Cedar role expansion via [`RoleRegistry::default_portico`]
//! - Fail-closed persona selection ([`resolve_active_persona`])
//! - Live workflow task inbox hydration (`PersonaSectionSpec::WorkflowInbox`)
//! - Cedar-pruned portlet grids + manifest `persona_affinities` discovery (`PersonaSectionSpec::PortletGrid`)

use std::collections::BTreeMap;
use std::str::FromStr;

use portico_core::{PersonaId, RoleName, RoleRegistry, VisualAccent};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::principal::ResolvedPrincipal;

/// Visual health and severity tone mapped onto portal CSS status tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthTone {
    /// Target SLA / quality metrics met.
    Healthy,
    /// Approaching threshold; monitor proactively.
    Watch,
    /// Partially degraded; remediation recommended.
    Degraded,
    /// Critical SLA breach or outage; immediate action required.
    Critical,
}

impl HealthTone {
    /// Returns the canonical lowercase string identifier (`data-tone` / `data-health`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Watch => "watch",
            Self::Degraded => "degraded",
            Self::Critical => "critical",
        }
    }

    /// Returns the portal CSS modifier class (`is-healthy`, `is-watch`, `is-degraded`, `is-critical`).
    pub const fn pill_class(self) -> &'static str {
        match self {
            Self::Healthy => "is-healthy",
            Self::Watch => "is-watch",
            Self::Degraded => "is-degraded",
            Self::Critical => "is-critical",
        }
    }

    /// Returns the matching standard `.pill-*` utility class.
    pub const fn badge_class(self) -> &'static str {
        match self {
            Self::Healthy => "pill-success",
            Self::Watch | Self::Degraded => "pill-warning",
            Self::Critical => "pill-danger",
        }
    }
}

/// Executive or operational KPI summary card rendered inside a responsive KPI strip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KpiCard {
    pub label: String,
    pub value: String,
    pub delta: String,
    pub tone: HealthTone,
    pub help_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drill_down_route: Option<String>,
}

/// Single tabular cell within a [`HealthRow`] supporting text, status pill, progress bar, or link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCell {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<HealthTone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
}

/// Single entity row inside a `PersonaSectionSpec::HealthMatrix` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthRow {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub cells: Vec<HealthCell>,
    pub tone: HealthTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drill_down_route: Option<String>,
}

/// Card rendered inside a [`LifecycleLane`] representing a versioned asset, slice, or release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleItem {
    pub id: String,
    pub title: String,
    pub version: String,
    pub runtime: String,
    pub status_label: String,
    pub tone: HealthTone,
    pub metrics: Vec<(String, String)>,
    pub badges: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_workflow_def_id: Option<String>,
}

/// Column/lane inside a `PersonaSectionSpec::LifecycleBoard` (e.g. Production vs Staging).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleLane {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub tone: HealthTone,
    pub items: Vec<LifecycleItem>,
}

/// Declarative micro-frontend portlet slot embedded inside a persona landing page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaPortletSlot {
    pub tile_id: String,
    pub widget_id: String,
    pub title: String,
    pub channel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u8>,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

/// Quick-action CTA displayed in the persona hero bar (navigation link or workflow starter).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaAction {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_workflow_def_id: Option<String>,
    pub tone: String,
}

/// Highlighted operational or governance callout card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalloutItem {
    pub title: String,
    pub body: String,
    pub tone: HealthTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
}

/// Algebraic Data Type describing all composable sections on a persona landing page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersonaSectionSpec {
    /// Responsive 4-column KPI summary cards.
    KpiStrip {
        title: String,
        subtitle: String,
        cards: Vec<KpiCard>,
    },
    /// Tabular health matrix with status pills and inline progress meters.
    HealthMatrix {
        title: String,
        subtitle: String,
        columns: Vec<String>,
        rows: Vec<HealthRow>,
    },
    /// Live workflow task inbox hydrated automatically from `state.workflow_store()`.
    WorkflowInbox {
        title: String,
        subtitle: String,
        show_timer_tick: bool,
        include_closed: bool,
        empty_message: String,
    },
    /// Two-column lifecycle board (e.g. Production vs Development / Staging).
    LifecycleBoard {
        title: String,
        subtitle: String,
        lanes: Vec<LifecycleLane>,
    },
    /// Cedar-pruned portlet grid with optional manifest `persona_affinities` auto-discovery.
    PortletGrid {
        title: String,
        subtitle: String,
        slots: Vec<PersonaPortletSlot>,
        include_manifest_affinities: bool,
    },
    /// Curated governance notices, runbooks, or operational alerts.
    CalloutList {
        title: String,
        subtitle: String,
        items: Vec<CalloutItem>,
    },
}

mod serde_persona_id {
    use super::{Deserialize, Deserializer, PersonaId, Serializer};

    pub fn serialize<S: Serializer>(val: &PersonaId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PersonaId, D::Error> {
        let raw = String::deserialize(d)?;
        PersonaId::parse(&raw).map_err(serde::de::Error::custom)
    }
}

mod serde_role_names {
    use super::{Deserialize, Deserializer, RoleName, Serialize, Serializer};

    pub fn serialize<S: Serializer>(roles: &[RoleName], s: S) -> Result<S::Ok, S::Error> {
        let strs: Vec<&str> = roles.iter().map(RoleName::as_str).collect();
        strs.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<RoleName>, D::Error> {
        let raw = Vec::<String>::deserialize(d)?;
        raw.into_iter()
            .map(|r| RoleName::parse(&r).map_err(serde::de::Error::custom))
            .collect()
    }
}

mod serde_visual_accent {
    use super::{Deserialize, Deserializer, FromStr, Serializer, VisualAccent};

    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn serialize<S: Serializer>(val: &VisualAccent, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val.as_data_role())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VisualAccent, D::Error> {
        let raw = String::deserialize(d)?;
        VisualAccent::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

/// Registration metadata describing an eligible persona landing experience.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaExperienceMeta {
    #[serde(with = "serde_persona_id")]
    pub id: PersonaId,
    pub label: String,
    pub short_label: String,
    pub tagline: String,
    #[serde(with = "serde_role_names")]
    pub match_roles: Vec<RoleName>,
    pub priority: u16,
    #[serde(with = "serde_visual_accent")]
    pub visual_accent: VisualAccent,
}

/// Complete declarative landing page specification returned by a [`crate::PortalExtension`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaExperienceSpec {
    pub meta: PersonaExperienceMeta,
    pub scope_label: String,
    pub quick_actions: Vec<PersonaAction>,
    pub sections: Vec<PersonaSectionSpec>,
}

/// Result of resolving which persona experience a principal should land on and switch between.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPersonaChoice {
    pub active: PersonaExperienceMeta,
    pub eligible: Vec<PersonaExperienceMeta>,
}

/// Resolves the active persona experience and eligible persona switcher list for `resolved`.
///
/// Rules (fail-closed):
/// 1. Expands `resolved.subject_roles` transitively via [`RoleRegistry::default_portico`].
/// 2. Collects every entry in `metas` whose `match_roles` intersect effective roles, sorted
///    by `priority` descending and then `id` ascending.
/// 3. When `requested` is `Some(req)`:
///    - Allows if `req` matches an entry in `eligible`.
///    - Allows if `resolved.is_governor()` and `req` exists in `metas`.
///    - Otherwise returns `Err(...)` so HTTP handlers fail closed with `403 Forbidden`.
/// 4. When `requested` is `None`:
///    - Selects the highest-priority eligible persona, or falls back to the lowest-priority
///      registered persona when no `match_roles` matched.
pub fn resolve_active_persona(
    metas: &[PersonaExperienceMeta],
    resolved: &ResolvedPrincipal,
    requested: Option<&str>,
) -> Result<ResolvedPersonaChoice, String> {
    if metas.is_empty() {
        return Err("no persona experiences are registered for this portal".to_owned());
    }

    let effective_roles = RoleRegistry::default_portico().effective_roles(&resolved.subject_roles);
    let mut eligible: Vec<PersonaExperienceMeta> = metas
        .iter()
        .filter(|meta| {
            meta.match_roles
                .iter()
                .any(|role| effective_roles.contains(role))
        })
        .cloned()
        .collect();
    eligible.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = eligible
            .iter()
            .find(|m| m.id.as_str().eq_ignore_ascii_case(req))
            .cloned()
        {
            return Ok(ResolvedPersonaChoice {
                active: found,
                eligible,
            });
        }

        if resolved.is_governor() {
            if let Some(found) = metas
                .iter()
                .find(|m| m.id.as_str().eq_ignore_ascii_case(req))
                .cloned()
            {
                let mut gov_eligible = eligible;
                if !gov_eligible.iter().any(|m| m.id == found.id) {
                    gov_eligible.push(found.clone());
                }
                return Ok(ResolvedPersonaChoice {
                    active: found,
                    eligible: gov_eligible,
                });
            }
            return Err(format!("persona '{req}' does not exist"));
        }

        return Err(format!(
            "principal '{}' is not entitled to access persona '{req}'",
            resolved.principal_slug
        ));
    }

    if let Some(top) = eligible.first().cloned() {
        return Ok(ResolvedPersonaChoice {
            active: top,
            eligible,
        });
    }

    let fallback = metas
        .iter()
        .min_by(|a, b| {
            let a_consumer_rank = u8::from(a.id.as_str() != "data_consumer");
            let b_consumer_rank = u8::from(b.id.as_str() != "data_consumer");
            a_consumer_rank
                .cmp(&b_consumer_rank)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.id.as_str().cmp(b.id.as_str()))
        })
        .cloned()
        .ok_or_else(|| "no fallback persona available".to_owned())?;

    Ok(ResolvedPersonaChoice {
        active: fallback.clone(),
        eligible: vec![fallback],
    })
}

#[cfg(test)]
mod tests {
    use portico_core::{DomainScope, PersonaId, Principal, RoleName, UserId, VisualAccent};

    use super::{HealthTone, PersonaExperienceMeta, resolve_active_persona};
    use crate::principal::ResolvedPrincipal;

    fn sample_metas() -> Vec<PersonaExperienceMeta> {
        vec![
            PersonaExperienceMeta {
                id: PersonaId::parse("data_governor").expect("valid id"),
                label: "Governance Console".to_owned(),
                short_label: "Governor".to_owned(),
                tagline: "Enterprise policy oversight".to_owned(),
                match_roles: vec![RoleName::parse("data_governor").expect("valid role")],
                priority: 100,
                visual_accent: VisualAccent::Provider,
            },
            PersonaExperienceMeta {
                id: PersonaId::parse("data_owner").expect("valid id"),
                label: "Owner Hub".to_owned(),
                short_label: "Owner".to_owned(),
                tagline: "Domain ownership and approvals".to_owned(),
                match_roles: vec![RoleName::parse("data_owner").expect("valid role")],
                priority: 80,
                visual_accent: VisualAccent::Owner,
            },
            PersonaExperienceMeta {
                id: PersonaId::parse("data_consumer").expect("valid id"),
                label: "Consumer Home".to_owned(),
                short_label: "Consumer".to_owned(),
                tagline: "Self-service discovery".to_owned(),
                match_roles: vec![RoleName::parse("data_consumer").expect("valid role")],
                priority: 20,
                visual_accent: VisualAccent::Consumer,
            },
        ]
    }

    fn principal_with_roles(slug: &str, roles: &[&str]) -> ResolvedPrincipal {
        ResolvedPrincipal {
            principal_slug: slug.to_owned(),
            display_name: slug.to_owned(),
            initials: String::new(),
            role_badge: roles.join(", "),
            principal: Principal::Human(UserId::parse(slug).expect("valid user")),
            subject_roles: roles
                .iter()
                .map(|r| RoleName::parse(r).expect("valid role"))
                .collect(),
            agent_roles: Vec::new(),
            visual_accent: VisualAccent::Consumer,
            auth_source: "test",
            impersonator: None,
            read_only: false,
            tenant_id: "production".to_owned(),
            scope: DomainScope::Enterprise,
        }
    }

    #[test]
    fn health_tone_helpers_return_expected_tokens() {
        assert_eq!(HealthTone::Healthy.as_str(), "healthy");
        assert_eq!(HealthTone::Watch.pill_class(), "is-watch");
        assert_eq!(HealthTone::Degraded.pill_class(), "is-degraded");
        assert_eq!(HealthTone::Critical.badge_class(), "pill-danger");
    }

    #[test]
    fn resolves_transitive_governor_role_and_priority_ordering() {
        let metas = sample_metas();
        let gov = principal_with_roles("gov-1", &["enterprise_data_governor", "data_owner"]);
        let choice = resolve_active_persona(&metas, &gov, None).expect("resolved");
        assert_eq!(choice.active.id.as_str(), "data_governor");
        assert_eq!(choice.eligible.len(), 2);
        assert_eq!(choice.eligible[0].id.as_str(), "data_governor");
        assert_eq!(choice.eligible[1].id.as_str(), "data_owner");

        // Governor can explicitly inspect any registered persona (e.g. consumer).
        let explicit =
            resolve_active_persona(&metas, &gov, Some("data_consumer")).expect("gov allowed");
        assert_eq!(explicit.active.id.as_str(), "data_consumer");
    }

    #[test]
    fn fails_closed_when_non_governor_requests_unentitled_persona() {
        let metas = sample_metas();
        let consumer = principal_with_roles("user-1", &["data_consumer"]);
        let err = resolve_active_persona(&metas, &consumer, Some("data_governor"))
            .expect_err("unentitled persona must fail closed");
        assert!(err.contains("not entitled"));
    }

    #[test]
    fn falls_back_to_consumer_persona_when_no_roles_match() {
        let metas = sample_metas();
        let unmatched = principal_with_roles("ops-1", &["data_operations"]);
        let choice = resolve_active_persona(&metas, &unmatched, None).expect("fallback");
        assert_eq!(choice.active.id.as_str(), "data_consumer");
    }
}
