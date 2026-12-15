//! Strongly-typed Person & Organizational Role `@Mention` Parser and Live Taxonomy Resolver.
//!
//! Supports both:
//! - **Role-based mentions** (preferred for resilience as role holders rotate):
//!   - Domain role: `@IO/Owner`, `@GF/Owner`, `@IG/Steward`, `@IG/SME`
//!   - Sub-domain role: `@IO/Order/Steward`, `@IO/Order/SME`, `@IG/Market_Execution/Steward`, `@GF/Assets_AUM/Steward`
//!   - Enterprise governance role: `@Governor`, `@Enterprise/Governor`
//! - **Direct person mentions** (when targeting a specific individual):
//!   - `@alice`, `@elena`, `@carol`
//!
//! All role mentions resolve dynamically against the live [`DomainTaxonomyRegistry`] so tagging
//! `@IO/Owner` or `@IO/Order/Steward` routes to whomever currently holds that role.

use std::collections::BTreeSet;

use crate::taxonomy::{
    DomainEntry, DomainTaxonomyRegistry, SubDomainEntry, TaxonomyId, TaxonomyRoleBinding,
};
use crate::users::UserDirectory;

/// Governance / stewardship role targeted by a role-based `@mention`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MentionRoleKind {
    Owner,
    Steward,
    Sme,
    Governor,
}

impl MentionRoleKind {
    /// Parses a role segment such as `Owner`, `Steward`, `SME`, or `Governor` (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" | "owners" | "data_owner" | "data-owner" => Some(Self::Owner),
            "steward" | "stewards" | "data_steward" | "data-steward" => Some(Self::Steward),
            "sme" | "smes" | "data_sme" | "data-sme" => Some(Self::Sme),
            "governor" | "governors" | "data_governor" | "enterprise_governor"
            | "enterprise_data_governor" => Some(Self::Governor),
            _ => None,
        }
    }

    #[must_use]
    pub const fn canonical_label(self) -> &'static str {
        match self {
            Self::Owner => "Owner",
            Self::Steward => "Steward",
            Self::Sme => "SME",
            Self::Governor => "Governor",
        }
    }
}

/// Typed representation of a parsed `@mention` target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MentionTarget {
    /// Direct mention of a specific individual (e.g. `@alice`).
    Person { principal_slug: String },
    /// Domain-level role mention (e.g. `@IO/Owner`, `@GF/Steward`).
    DomainRole {
        domain_id: TaxonomyId,
        role: MentionRoleKind,
    },
    /// Sub-domain-level role mention (e.g. `@IO/Order/Steward`, `@IG/Market_Execution/Steward`).
    SubDomainRole {
        domain_id: TaxonomyId,
        sub_domain_id: TaxonomyId,
        role: MentionRoleKind,
    },
    /// Enterprise-level role mention (e.g. `@Governor`, `@Enterprise/Governor`).
    EnterpriseRole { role: MentionRoleKind },
}

/// A parsed `@mention` occurrence with its original text token, canonical display token, and ADT target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMention {
    pub raw_token: String,
    pub canonical_token: String,
    pub target: MentionTarget,
}

/// Live resolved recipient of a `@mention` against the organizational taxonomy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMentionRecipient {
    pub principal_slug: String,
    pub display_name: String,
    pub via_token: String,
    pub is_role_mention: bool,
}

/// Directory entry for UI quick-insert role mention pickers (e.g. `+ @IO/Owner`, `+ @IO/Order/SME`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionDirectoryEntry {
    pub token: String,
    pub domain_id: String,
    pub role_label: String,
    pub current_holders: Vec<String>,
}

/// Formats a compact, round-trippable sub-domain segment for role mention tokens
/// (e.g. `"Market Execution & Analytics"` -> `"Market_Execution_Analytics"`, `"Order"` -> `"Order"`).
#[must_use]
pub fn sub_domain_mention_slug(sub_domain: &SubDomainEntry) -> String {
    let words: Vec<String> = sub_domain
        .name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect();
    if words.is_empty() {
        sub_domain.id.as_str().to_owned()
    } else {
        words.join("_")
    }
}

/// Canonical domain code segment for role mentions (e.g. `"L&C"` -> `"LC"`, `"IG"` -> `"IG"`).
#[must_use]
pub fn domain_mention_code(domain: &DomainEntry) -> String {
    let clean: String = domain
        .code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    if clean.is_empty() {
        domain.id.as_str().to_ascii_uppercase()
    } else {
        clean.to_ascii_uppercase()
    }
}

/// Formats a canonical `@Domain/Role` or `@Domain/SubDomain/Role` token.
#[must_use]
pub fn format_role_mention_token(
    taxonomy: &DomainTaxonomyRegistry,
    domain_id: &str,
    sub_domain_id: Option<&str>,
    role: MentionRoleKind,
) -> String {
    if matches!(role, MentionRoleKind::Governor) {
        return "@Governor".to_owned();
    }
    let Some(dom) = taxonomy.find_domain(domain_id) else {
        return format!("@{}/{}", domain_id.to_ascii_uppercase(), role.canonical_label());
    };
    let dom_code = domain_mention_code(dom);
    if let Some(sd_raw) = sub_domain_id
        && let Some(sd) = taxonomy.find_sub_domain(sd_raw, Some(&dom.id))
    {
        return format!(
            "@{}/{}/{}",
            dom_code,
            sub_domain_mention_slug(sd),
            role.canonical_label()
        );
    }
    format!("@{dom_code}/{}", role.canonical_label())
}

fn find_domain_for_mention<'a>(
    taxonomy: &'a DomainTaxonomyRegistry,
    segment: &str,
) -> Option<&'a DomainEntry> {
    let needle = segment.trim();
    if needle.is_empty() {
        return None;
    }
    if let Some(dom) = taxonomy.find_domain(needle) {
        return Some(dom);
    }
    let norm: String = needle
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    taxonomy.domains().into_iter().find(|d| {
        let code_norm: String = d
            .code
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        d.id.as_str().eq_ignore_ascii_case(&norm) || code_norm == norm
    })
}

fn tokenize_alnum_words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn find_sub_domain_for_mention<'a>(
    taxonomy: &'a DomainTaxonomyRegistry,
    domain_id: &TaxonomyId,
    segment: &str,
) -> Option<&'a SubDomainEntry> {
    let needle = segment.trim();
    if needle.is_empty() {
        return None;
    }
    if let Some(sd) = taxonomy.find_sub_domain(needle, Some(domain_id)) {
        return Some(sd);
    }
    let query_words = tokenize_alnum_words(needle);
    if query_words.is_empty() {
        return None;
    }
    let query_joined = query_words.join("_");
    let candidates = taxonomy.sub_domains_for_domain(domain_id);

    // 1. Exact slug or exact word-sequence match
    if let Some(exact) = candidates.iter().find(|sd| {
        let sd_words = tokenize_alnum_words(&sd.name);
        sd.id.as_str().eq_ignore_ascii_case(&query_joined)
            || sd_words == query_words
            || sub_domain_mention_slug(sd).eq_ignore_ascii_case(needle)
    }) {
        return Some(*exact);
    }

    // 2. Every query word matches a word (or word prefix) in the sub-domain name/id
    candidates.into_iter().find(|sd| {
        let sd_words = tokenize_alnum_words(&sd.name);
        let id_words = tokenize_alnum_words(sd.id.as_str());
        query_words.iter().all(|qw| {
            sd_words.iter().any(|sw| sw == qw || sw.starts_with(qw))
                || id_words.iter().any(|iw| iw == qw || iw.starts_with(qw))
        })
    })
}

/// Parses a single `@...` mention token (with or without leading `@`) into a [`ParsedMention`].
#[must_use]
pub fn parse_mention_token(raw_token: &str, taxonomy: &DomainTaxonomyRegistry) -> Option<ParsedMention> {
    let body = raw_token.trim().strip_prefix('@').unwrap_or(raw_token.trim());
    if body.is_empty() {
        return None;
    }
    let parts: Vec<&str> = body.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [single] => {
            if let Some(MentionRoleKind::Governor) = MentionRoleKind::parse(single) {
                return Some(ParsedMention {
                    raw_token: format!("@{body}"),
                    canonical_token: "@Governor".to_owned(),
                    target: MentionTarget::EnterpriseRole {
                        role: MentionRoleKind::Governor,
                    },
                });
            }
            let slug = single.to_ascii_lowercase();
            if slug.len() >= 2
                && slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                let canonical = if single.contains('-') && single.chars().any(char::is_uppercase) {
                    format!("@{single}")
                } else {
                    format!("@{slug}")
                };
                Some(ParsedMention {
                    raw_token: format!("@{body}"),
                    canonical_token: canonical,
                    target: MentionTarget::Person {
                        principal_slug: slug,
                    },
                })
            } else {
                None
            }
        }
        [first, second] => {
            if first.eq_ignore_ascii_case("enterprise")
                && let Some(MentionRoleKind::Governor) = MentionRoleKind::parse(second)
            {
                return Some(ParsedMention {
                    raw_token: format!("@{body}"),
                    canonical_token: "@Governor".to_owned(),
                    target: MentionTarget::EnterpriseRole {
                        role: MentionRoleKind::Governor,
                    },
                });
            }
            let dom = find_domain_for_mention(taxonomy, first)?;
            let role = MentionRoleKind::parse(second)?;
            let canonical_token = format_role_mention_token(taxonomy, dom.id.as_str(), None, role);
            Some(ParsedMention {
                raw_token: format!("@{body}"),
                canonical_token,
                target: MentionTarget::DomainRole {
                    domain_id: dom.id.clone(),
                    role,
                },
            })
        }
        [first, second, third] => {
            let dom = find_domain_for_mention(taxonomy, first)?;
            let sd = find_sub_domain_for_mention(taxonomy, &dom.id, second)?;
            let role = MentionRoleKind::parse(third)?;
            let canonical_token = format_role_mention_token(
                taxonomy,
                dom.id.as_str(),
                Some(sd.id.as_str()),
                role,
            );
            Some(ParsedMention {
                raw_token: format!("@{body}"),
                canonical_token,
                target: MentionTarget::SubDomainRole {
                    domain_id: dom.id.clone(),
                    sub_domain_id: sd.id.clone(),
                    role,
                },
            })
        }
        _ => None,
    }
}

/// Scans free-form text for all valid `@mentions` (both role-based like `@IO/Owner`,
/// `@IO/Order/Steward`, `@Governor` and person-based like `@alice`), ignoring email addresses.
#[must_use]
pub fn extract_mentions(text: &str, taxonomy: &DomainTaxonomyRegistry) -> Vec<ParsedMention> {
    let mut results = Vec::new();
    let mut seen_canonical = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            // Skip email addresses like `alice@meridian.com` where `@` is preceded by an identifier char.
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'.'
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !prev_is_ident {
                let start = i;
                let mut end = i + 1;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_alphanumeric()
                        || b == b'/'
                        || b == b'_'
                        || b == b'-'
                        || b == b'&'
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let candidate = text[start..end].trim_end_matches(['/', '-', '&']);
                if let Some(parsed) = parse_mention_token(candidate, taxonomy)
                    && seen_canonical.insert(parsed.canonical_token.clone())
                {
                    results.push(parsed);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }

    results
}

/// Resolves parsed `@mentions` against the live [`DomainTaxonomyRegistry`] and [`UserDirectory`]
/// into concrete recipients, resolving both `@initials` (e.g. `@jxb`) and `@First-Last`
/// (e.g. `@Jack-Brewer`) person mentions as well as role mentions (`@IG/Owner`, `@Governor`).
#[must_use]
pub fn resolve_mention_recipients_with_users(
    mentions: &[ParsedMention],
    taxonomy: &DomainTaxonomyRegistry,
    users: &UserDirectory,
    governors: &[(&str, &str)],
) -> Vec<ResolvedMentionRecipient> {
    let mut out = Vec::new();
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    let mut push_unique = |slug: &str, name: &str, via: &str, is_role: bool| {
        let slug_norm = slug.trim().to_ascii_lowercase();
        if slug_norm.is_empty() {
            return;
        }
        let enriched_name = users
            .resolve_by_slug(&slug_norm)
            .map_or_else(|| name.to_owned(), crate::users::UserProfileRecord::display_full_with_initials);
        if seen_pairs.insert((slug_norm.clone(), via.to_owned())) {
            out.push(ResolvedMentionRecipient {
                principal_slug: slug_norm,
                display_name: enriched_name,
                via_token: via.to_owned(),
                is_role_mention: is_role,
            });
        }
    };

    for m in mentions {
        match &m.target {
            MentionTarget::Person { principal_slug } => {
                if let Some(profile) = users.resolve_any(principal_slug) {
                    push_unique(
                        &profile.principal_slug,
                        &profile.display_full_with_initials(),
                        &m.canonical_token,
                        false,
                    );
                } else {
                    let display = taxonomy
                        .assignments_for_principal(principal_slug)
                        .into_iter()
                        .next()
                        .map(|a| a.display_name.clone())
                        .or_else(|| {
                            governors
                                .iter()
                                .find(|(s, _)| s.eq_ignore_ascii_case(principal_slug))
                                .map(|(_, d)| (*d).to_owned())
                        })
                        .unwrap_or_else(|| format!("@{principal_slug}"));
                    push_unique(principal_slug, &display, &m.canonical_token, false);
                }
            }
            MentionTarget::EnterpriseRole {
                role: MentionRoleKind::Governor,
            } => {
                for (slug, name) in governors {
                    push_unique(slug, name, &m.canonical_token, true);
                }
            }
            MentionTarget::EnterpriseRole { .. } => {}
            MentionTarget::DomainRole { domain_id, role } => match role {
                MentionRoleKind::Owner => {
                    for a in taxonomy.owners_for_domain(domain_id) {
                        push_unique(
                            a.principal_slug.as_str(),
                            &a.display_name,
                            &m.canonical_token,
                            true,
                        );
                    }
                }
                MentionRoleKind::Steward => {
                    let mut found_any = false;
                    for a in taxonomy.assignments() {
                        if matches!(
                            &a.binding,
                            TaxonomyRoleBinding::DataSteward { domain_id: d, .. } if *d == *domain_id
                        ) {
                            found_any = true;
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    }
                    if !found_any {
                        for a in taxonomy.owners_for_domain(domain_id) {
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    }
                }
                MentionRoleKind::Sme => {
                    let mut found_any = false;
                    for a in taxonomy.assignments() {
                        if matches!(
                            &a.binding,
                            TaxonomyRoleBinding::DataSme { domain_id: d, .. } if *d == *domain_id
                        ) {
                            found_any = true;
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    }
                    if !found_any {
                        for a in taxonomy.owners_for_domain(domain_id) {
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    }
                }
                MentionRoleKind::Governor => {
                    for (slug, name) in governors {
                        push_unique(slug, name, &m.canonical_token, true);
                    }
                }
            },
            MentionTarget::SubDomainRole {
                domain_id,
                sub_domain_id,
                role,
            } => match role {
                MentionRoleKind::Steward => {
                    let stewards = taxonomy.stewards_for_sub_domain(sub_domain_id);
                    if stewards.is_empty() {
                        for a in taxonomy.owners_for_domain(domain_id) {
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    } else {
                        for a in stewards {
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    }
                }
                MentionRoleKind::Sme => {
                    let smes = taxonomy.smes_for_sub_domain(sub_domain_id);
                    if smes.is_empty() {
                        for a in taxonomy.stewards_for_sub_domain(sub_domain_id) {
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    } else {
                        for a in smes {
                            push_unique(
                                a.principal_slug.as_str(),
                                &a.display_name,
                                &m.canonical_token,
                                true,
                            );
                        }
                    }
                }
                MentionRoleKind::Owner => {
                    for a in taxonomy.owners_for_domain(domain_id) {
                        push_unique(
                            a.principal_slug.as_str(),
                            &a.display_name,
                            &m.canonical_token,
                            true,
                        );
                    }
                }
                MentionRoleKind::Governor => {
                    for (slug, name) in governors {
                        push_unique(slug, name, &m.canonical_token, true);
                    }
                }
            },
        }
    }

    out
}

/// Resolves parsed `@mentions` against the live [`DomainTaxonomyRegistry`] into concrete recipients.
///
/// `governors` supplies the enterprise governor `(principal_slug, display_name)` list for `@Governor`.
#[must_use]
pub fn resolve_mention_recipients(
    mentions: &[ParsedMention],
    taxonomy: &DomainTaxonomyRegistry,
    governors: &[(&str, &str)],
) -> Vec<ResolvedMentionRecipient> {
    resolve_mention_recipients_with_users(mentions, taxonomy, &UserDirectory::new(), governors)
}

/// Builds a concise directory of live role-based `@mention` tokens from the organizational taxonomy
/// (domain owners + populated sub-domain stewards/SMEs + `@Governor`) for UI quick-insert pickers.
#[must_use]
pub fn taxonomy_mention_directory(
    taxonomy: &DomainTaxonomyRegistry,
    governors: &[(&str, &str)],
) -> Vec<MentionDirectoryEntry> {
    let mut entries = Vec::new();
    for dom in taxonomy.domains() {
        let owners: Vec<String> = taxonomy
            .owners_for_domain(&dom.id)
            .into_iter()
            .map(|a| a.display_name.clone())
            .collect();
        entries.push(MentionDirectoryEntry {
            token: format_role_mention_token(taxonomy, dom.id.as_str(), None, MentionRoleKind::Owner),
            domain_id: dom.id.as_str().to_owned(),
            role_label: format!("{} Owner", dom.code),
            current_holders: owners,
        });

        for sd in taxonomy.sub_domains_for_domain(&dom.id) {
            let stewards: Vec<String> = taxonomy
                .stewards_for_sub_domain(&sd.id)
                .into_iter()
                .map(|a| a.display_name.clone())
                .collect();
            if !stewards.is_empty() {
                entries.push(MentionDirectoryEntry {
                    token: format_role_mention_token(
                        taxonomy,
                        dom.id.as_str(),
                        Some(sd.id.as_str()),
                        MentionRoleKind::Steward,
                    ),
                    domain_id: dom.id.as_str().to_owned(),
                    role_label: format!("{} / {} Steward", dom.code, sd.name),
                    current_holders: stewards,
                });
            }
            let smes: Vec<String> = taxonomy
                .smes_for_sub_domain(&sd.id)
                .into_iter()
                .map(|a| a.display_name.clone())
                .collect();
            if !smes.is_empty() {
                entries.push(MentionDirectoryEntry {
                    token: format_role_mention_token(
                        taxonomy,
                        dom.id.as_str(),
                        Some(sd.id.as_str()),
                        MentionRoleKind::Sme,
                    ),
                    domain_id: dom.id.as_str().to_owned(),
                    role_label: format!("{} / {} SME", dom.code, sd.name),
                    current_holders: smes,
                });
            }
        }
    }

    entries.push(MentionDirectoryEntry {
        token: "@Governor".to_owned(),
        domain_id: "all".to_owned(),
        role_label: "Enterprise Data Governor".to_owned(),
        current_holders: governors.iter().map(|(_, n)| (*n).to_owned()).collect(),
    });
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_taxonomy() -> DomainTaxonomyRegistry {
        let json = r#"{
            "domains": [
                {
                    "id": "ig", "code": "IG", "name": "Investment Group (IG)", "sort_order": 1,
                    "sub_domains": [
                        { "id": "ig_market_execution_analytics", "name": "Market Execution & Analytics", "sort_order": 1 }
                    ]
                },
                {
                    "id": "io", "code": "IO", "name": "Investment Ops (IO)", "sort_order": 2,
                    "sub_domains": [
                        { "id": "io_order", "name": "Order", "sort_order": 1 }
                    ]
                },
                {
                    "id": "gf", "code": "GF", "name": "Global Finance (GF)", "sort_order": 3,
                    "sub_domains": [
                        { "id": "gf_assets_aum", "name": "Assets (AUM)", "sort_order": 1 }
                    ]
                }
            ],
            "role_assignments": [
                { "id": "o-ig", "principal_slug": "alice", "display_name": "Alice Chen", "role": "data_owner", "domain_id": "ig", "sub_domain_id": null },
                { "id": "o-io", "principal_slug": "robert", "display_name": "Robert Alvarez", "role": "data_owner", "domain_id": "io", "sub_domain_id": null },
                { "id": "o-gf", "principal_slug": "claire", "display_name": "Claire Bennett", "role": "data_owner", "domain_id": "gf", "sub_domain_id": null },
                { "id": "s-ig", "principal_slug": "elena", "display_name": "Elena Park", "role": "data_steward", "domain_id": "ig", "sub_domain_id": "ig_market_execution_analytics" },
                { "id": "m-io", "principal_slug": "omar", "display_name": "Omar Farooq", "role": "data_sme", "domain_id": "io", "sub_domain_id": "io_order" },
                { "id": "s-gf", "principal_slug": "mei", "display_name": "Mei-Ling Zhou", "role": "data_steward", "domain_id": "gf", "sub_domain_id": "gf_assets_aum" }
            ]
        }"#;
        let val = crate::json::JsonValue::parse(json).expect("valid json");
        DomainTaxonomyRegistry::from_json_value(&val).expect("valid taxonomy fixture")
    }

    #[test]
    fn parses_role_and_person_mentions_and_ignores_emails() {
        let tax = sample_taxonomy();
        let text = "Hey @GF/Owner and @IO/Order/SME (cc @IG/Market_Execution/Steward, @Governor, @alice) — please email ops@meridian.com!";
        let mentions = extract_mentions(text, &tax);
        let tokens: Vec<&str> = mentions.iter().map(|m| m.canonical_token.as_str()).collect();
        assert_eq!(
            tokens,
            vec![
                "@GF/Owner",
                "@IO/Order/SME",
                "@IG/Market_Execution_Analytics/Steward",
                "@Governor",
                "@alice"
            ]
        );

        let recipients = resolve_mention_recipients(&mentions, &tax, &[("carol", "Carol Vance")]);
        let slugs: Vec<&str> = recipients
            .iter()
            .map(|r| r.principal_slug.as_str())
            .collect();
        assert!(slugs.contains(&"claire"));
        assert!(slugs.contains(&"omar"));
        assert!(slugs.contains(&"elena"));
        assert!(slugs.contains(&"carol"));
        assert!(slugs.contains(&"alice"));
        assert!(!slugs.contains(&"meridian"));
    }

    #[test]
    fn resolves_subdomain_steward_and_falls_back_to_domain_owner_when_unassigned() {
        let tax = sample_taxonomy();
        // @IO/Order/Steward has no explicit steward assigned yet -> routes cleanly to IO Domain Owner (robert)
        let mentions = extract_mentions("Looping in @IO/Order/Steward and @GF/AUM/Steward", &tax);
        let recipients = resolve_mention_recipients(&mentions, &tax, &[("carol", "Carol Vance")]);
        assert!(recipients.iter().any(|r| r.principal_slug == "robert" && r.via_token == "@IO/Order/Steward"));
        assert!(recipients.iter().any(|r| r.principal_slug == "mei" && r.via_token == "@GF/Assets_AUM/Steward"));
    }

    #[test]
    fn resolves_initials_and_hyphenated_full_name_mentions() {
        let tax = sample_taxonomy();
        let mut users = UserDirectory::new();
        users
            .load_json_str(
                r#"{
                "users": [
                    { "principal_slug": "jack", "first_name": "Jack", "last_name": "Brewer", "initials": "JXB" },
                    { "principal_slug": "alice", "first_name": "Alice", "last_name": "Chen", "initials": "AKC" }
                ]
            }"#,
            )
            .expect("load users");
        let mentions = extract_mentions("cc @jxb and @Jack-Brewer plus @AKC!", &tax);
        let recipients = resolve_mention_recipients_with_users(&mentions, &tax, &users, &[]);
        assert!(recipients.iter().any(|r| r.principal_slug == "jack" && r.via_token == "@jxb" && r.display_name == "Jack Brewer (JXB)"));
        assert!(recipients.iter().any(|r| r.principal_slug == "jack" && r.via_token == "@Jack-Brewer"));
        assert!(recipients.iter().any(|r| r.principal_slug == "alice" && r.via_token == "@akc" && r.display_name == "Alice Chen (AKC)"));
    }
}
