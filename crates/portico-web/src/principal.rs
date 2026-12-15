use portico_core::{DomainScope, Principal, RoleName, RoleRegistry, UserId, VisualAccent};
use portico_kernel::{JwtClaims, TrustError};

/// Normalizes a tenant identifier into a lowercase ASCII slug (`production` fallback).
pub fn normalize_tenant_id(raw: Option<&str>) -> String {
    crate::request_context::TenantId::normalize(raw).into_string()
}

/// Authenticated (or dev-selected) portal principal resolved for a request.
#[derive(Debug, Clone)]
pub struct ResolvedPrincipal {
    pub principal_slug: String,
    pub display_name: String,
    pub initials: String,
    pub role_badge: String,
    pub principal: Principal,
    pub subject_roles: Vec<RoleName>,
    pub agent_roles: Vec<RoleName>,
    pub visual_accent: VisualAccent,
    pub auth_source: &'static str,
    pub impersonator: Option<String>,
    pub read_only: bool,
    pub tenant_id: String,
    pub scope: DomainScope,
}

impl ResolvedPrincipal {
    /// Attaches an explicit organizational [`DomainScope`] to this resolved principal.
    #[must_use]
    pub fn with_scope(mut self, scope: DomainScope) -> Self {
        self.scope = scope;
        self
    }

    /// Attaches validated user initials (e.g. `"JXB"`) to this resolved principal.
    #[must_use]
    pub fn with_initials(mut self, initials: impl Into<String>) -> Self {
        self.initials = initials.into();
        self
    }

    /// Formats `"Full Name (INITIALS)"` when initials are present, otherwise `"Full Name"`.
    #[must_use]
    pub fn display_with_initials(&self) -> String {
        if self.initials.trim().is_empty() {
            self.display_name.clone()
        } else {
            format!("{} ({})", self.display_name, self.initials)
        }
    }
    /// Returns a human-readable Title Case role label (e.g. `"Data Owner"`, `"Data SME"`,
    /// `"Agent OBO · Data Owner"`) derived from `role_badge`, suitable for UI breadcrumbs and prose.
    #[must_use]
    pub fn role_display_label(&self) -> String {
        format_role_badge_label(&self.role_badge)
    }

    /// Returns `true` if this principal is an authentic, non-impersonating Data Governor
    /// eligible to perform governor operations and start read-only "View As" impersonation.
    pub fn is_governor(&self) -> bool {
        !self.read_only
            && self.impersonator.is_none()
            && self.subject_roles.iter().any(|role| {
                matches!(
                    role.as_str(),
                    "enterprise_data_governor" | "data_governor"
                )
            })
    }

    /// Returns `true` if this principal holds the `data_owner` role (or is a governor).
    pub fn is_owner_or_governor(&self) -> bool {
        self.is_governor()
            || self
                .subject_roles
                .iter()
                .any(|role| role.as_str() == "data_owner")
    }

    /// Domain-neutral fallback principal used when no JWT is present and no dev principals are configured.
    pub fn default_anonymous() -> Self {
        Self {
            principal_slug: "viewer".to_owned(),
            display_name: "Portal Viewer".to_owned(),
            initials: "PKV".to_owned(),
            role_badge: "data_consumer".to_owned(),
            principal: Principal::Human(UserId::parse("viewer").expect("constant valid user")),
            subject_roles: vec![RoleName::parse("data_consumer").expect("constant valid role")],
            agent_roles: Vec::new(),
            visual_accent: VisualAccent::Consumer,
            auth_source: "default-fallback",
            impersonator: None,
            read_only: false,
            tenant_id: "production".to_owned(),
            scope: DomainScope::Enterprise,
        }
    }

    /// Builds a `ResolvedPrincipal` from verified OIDC/JWT claims.
    pub fn from_jwt_claims(claims: &JwtClaims) -> Result<Self, TrustError> {
        let (principal, roles) = claims.into_principal_and_roles()?;
        let effective_roles = if roles.is_empty() {
            vec![RoleName::parse("data_consumer").expect("constant valid role")]
        } else {
            roles
        };
        let registry = RoleRegistry::default_portico();
        let is_gov_role = effective_roles.iter().any(|role| {
            matches!(
                role.as_str(),
                "enterprise_data_governor" | "data_governor"
            )
        });
        let visual_accent = if is_gov_role {
            VisualAccent::Provider
        } else if principal.is_agent() {
            VisualAccent::Creator
        } else {
            effective_roles
                .first()
                .map_or(VisualAccent::Consumer, |role| registry.visual_accent_for(role))
        };
        let slug = if principal.is_agent() {
            principal.actor_id().to_owned()
        } else {
            claims.sub.clone()
        };
        let display_name = claims
            .name
            .clone()
            .unwrap_or_else(|| claims.sub.clone());
        let roles_label = effective_roles
            .iter()
            .map(RoleName::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let role_badge = if principal.is_agent() {
            format!("jwt_obo · {roles_label} ∩ agent")
        } else {
            format!("jwt · {roles_label}")
        };
        let auth_source = if claims.impersonator.is_some() {
            "impersonation"
        } else {
            "jwt-bearer"
        };

        Ok(Self {
            principal_slug: slug,
            display_name,
            initials: String::new(),
            role_badge,
            principal,
            subject_roles: effective_roles,
            agent_roles: Vec::new(),
            visual_accent,
            auth_source,
            impersonator: claims.impersonator.clone(),
            read_only: claims.read_only,
            tenant_id: normalize_tenant_id(claims.tenant_id.as_deref()),
            scope: DomainScope::Enterprise,
        })
    }
}

/// Specification of a selectable development principal provided by a `PortalExtension`.
#[derive(Debug, Clone)]
pub struct DevPrincipalSpec {
    pub slug: String,
    pub label: String,
    pub resolved: ResolvedPrincipal,
    pub impersonatable: bool,
}

/// Converts a raw Cedar/system `role_badge` string (such as `"data_owner"`,
/// `"enterprise_data_governor → data_governor"`, or `"agent_obo · data_owner ∩ agent"`)
/// into a clean human-readable display label (e.g. `"Data Owner"`, `"Enterprise Data Governor"`,
/// `"Agent OBO · Data Owner"`).
#[must_use]
pub fn format_role_badge_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let (is_obo, core) = if let Some(rest) = trimmed.strip_prefix("agent_obo ·") {
        (true, rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("jwt_obo ·") {
        (true, rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("jwt ·") {
        (false, rest.trim())
    } else {
        (false, trimmed)
    };

    // Drop transitive inheritance suffix (`→ data_governor`) and OBO intersection suffix (`∩ agent`)
    // so the UI shows the primary human-facing role cleanly.
    let primary = core
        .split('→')
        .next()
        .unwrap_or(core)
        .split('∩')
        .next()
        .unwrap_or(core)
        .trim();

    let formatted = primary
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .map(format_single_role_token)
        .collect::<Vec<_>>()
        .join(", ");

    if is_obo {
        if formatted.is_empty() {
            "Agent OBO".to_owned()
        } else {
            format!("Agent OBO · {formatted}")
        }
    } else {
        formatted
    }
}

fn format_single_role_token(token: &str) -> String {
    match token.to_ascii_lowercase().as_str() {
        "data_owner" => "Data Owner".to_owned(),
        "data_steward" => "Data Steward".to_owned(),
        "data_sme" => "Data SME".to_owned(),
        "product_creator" => "Data Product Creator".to_owned(),
        "data_consumer" => "Data Consumer".to_owned(),
        "data_governor" => "Data Governor".to_owned(),
        "enterprise_data_governor" => "Enterprise Data Governor".to_owned(),
        "ai_agent" => "AI Agent".to_owned(),
        _ => token
            .split(['_', '-'])
            .filter(|w| !w.is_empty())
            .map(|word| match word.to_ascii_lowercase().as_str() {
                "sme" => "SME".to_owned(),
                "obo" => "OBO".to_owned(),
                "ai" => "AI".to_owned(),
                "cls" => "CLS".to_owned(),
                "rls" => "RLS".to_owned(),
                "sod" => "SoD".to_owned(),
                other => {
                    let mut chars = other.chars();
                    match chars.next() {
                        Some(first) => {
                            let mut out = first.to_uppercase().to_string();
                            out.push_str(chars.as_str());
                            out
                        }
                        None => String::new(),
                    }
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_cedar_role_badges_into_human_labels() {
        assert_eq!(format_role_badge_label("data_owner"), "Data Owner");
        assert_eq!(format_role_badge_label("data_steward"), "Data Steward");
        assert_eq!(format_role_badge_label("data_sme"), "Data SME");
        assert_eq!(
            format_role_badge_label("product_creator"),
            "Data Product Creator"
        );
        assert_eq!(format_role_badge_label("data_consumer"), "Data Consumer");
        assert_eq!(
            format_role_badge_label("enterprise_data_governor → data_governor"),
            "Enterprise Data Governor"
        );
        assert_eq!(
            format_role_badge_label("agent_obo · data_owner ∩ agent"),
            "Agent OBO · Data Owner"
        );
        assert_eq!(format_role_badge_label("jwt · data_owner"), "Data Owner");
        assert_eq!(
            format_role_badge_label("jwt_obo · data_sme ∩ agent"),
            "Agent OBO · Data SME"
        );
    }
}
