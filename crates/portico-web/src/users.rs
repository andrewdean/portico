//! Portal-level User Directory, Initials, Profile, Preferences & Home Tabs persistence.
//!
//! Provides:
//! - [`PortalUserStore`]: thread-safe [`UserDirectory`] backed by in-memory `RwLock`,
//!   Valkey snapshot cache (`portico:kernel:users:v1`), and normalized `PostgreSQL` table
//!   `portico_kernel.users` (with a `UNIQUE (initials)` constraint).
//! - Dual `PostgreSQL` + Valkey persistence helpers for per-user preferences
//!   (`portico_kernel.user_preferences`) and saved Home Page tabs
//!   (`portico_kernel.user_home_tabs`), with `PostgreSQL` read-through fallback so
//!   preferences and custom tabs survive restarts and stay active across sessions.
//! - HTTP handlers for `/profile`, `/api/user/profile`, and `/api/users`.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use portico_core::{
    CompositionPolicy, DomainTaxonomyRegistry, FullName, UserDirectory, UserIdentityError,
    UserInitials, UserProfileRecord,
};
use portico_kernel::{PgBackend, SqlParam, ValkeyBackend};

use crate::generated::persona_views::{
    UserProfilePageModel, UserProfileTabItem, render_user_profile_page_html,
};
use crate::handlers::{
    PageQuery, PortalState, jwt_unauthorized_json, load_sanitized_home_tabs,
    load_user_preferences_for,
};
use crate::principal::DevPrincipalSpec;

/// Valkey key storing the serialized portal user directory snapshot.
pub const VALKEY_USERS_KEY: &str = "portico:kernel:users:v1";

/// Optional environment variable pointing to a runtime users JSON file override.
pub const ENV_USERS_FILE: &str = "PORTICO_USERS_FILE";

/// `PostgreSQL` schema owning user directory, preferences, and Home tab tables.
pub const USERS_SCHEMA: &str = "portico_kernel";

const CREATE_USERS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.users (\
    principal_slug TEXT PRIMARY KEY, \
    first_name TEXT NOT NULL, \
    last_name TEXT NOT NULL, \
    initials TEXT NOT NULL UNIQUE, \
    title TEXT NOT NULL DEFAULT '', \
    department TEXT NOT NULL DEFAULT '', \
    email TEXT NOT NULL DEFAULT '', \
    is_agent BOOLEAN NOT NULL DEFAULT FALSE, \
    roles_json TEXT NOT NULL DEFAULT '[]'\
)";

const UPSERT_USER_SQL: &str = "\
INSERT INTO portico_kernel.users \
    (principal_slug, first_name, last_name, initials, title, department, email, is_agent, roles_json) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
ON CONFLICT (principal_slug) DO UPDATE SET \
    first_name = EXCLUDED.first_name, \
    last_name = EXCLUDED.last_name, \
    initials = EXCLUDED.initials, \
    title = EXCLUDED.title, \
    department = EXCLUDED.department, \
    email = EXCLUDED.email, \
    is_agent = EXCLUDED.is_agent, \
    roles_json = EXCLUDED.roles_json";

const CREATE_USER_PREFS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.user_preferences (\
    tenant_id TEXT NOT NULL, \
    principal_slug TEXT NOT NULL, \
    prefs_json TEXT NOT NULL, \
    updated_at_unix BIGINT NOT NULL DEFAULT 0, \
    PRIMARY KEY (tenant_id, principal_slug)\
)";

const UPSERT_USER_PREFS_SQL: &str = "\
INSERT INTO portico_kernel.user_preferences (tenant_id, principal_slug, prefs_json, updated_at_unix) \
VALUES ($1, $2, $3, $4) \
ON CONFLICT (tenant_id, principal_slug) DO UPDATE SET \
    prefs_json = EXCLUDED.prefs_json, \
    updated_at_unix = EXCLUDED.updated_at_unix";

const SELECT_USER_PREFS_SQL: &str = "\
SELECT prefs_json FROM portico_kernel.user_preferences \
WHERE tenant_id = $1 AND principal_slug = $2";

const CREATE_USER_HOME_TABS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS portico_kernel.user_home_tabs (\
    tenant_id TEXT NOT NULL, \
    principal_slug TEXT NOT NULL, \
    tabs_json TEXT NOT NULL, \
    updated_at_unix BIGINT NOT NULL DEFAULT 0, \
    PRIMARY KEY (tenant_id, principal_slug)\
)";

const UPSERT_USER_HOME_TABS_SQL: &str = "\
INSERT INTO portico_kernel.user_home_tabs (tenant_id, principal_slug, tabs_json, updated_at_unix) \
VALUES ($1, $2, $3, $4) \
ON CONFLICT (tenant_id, principal_slug) DO UPDATE SET \
    tabs_json = EXCLUDED.tabs_json, \
    updated_at_unix = EXCLUDED.updated_at_unix";

const SELECT_USER_HOME_TABS_SQL: &str = "\
SELECT tabs_json FROM portico_kernel.user_home_tabs \
WHERE tenant_id = $1 AND principal_slug = $2";

/// Thread-safe portal user directory backed by in-memory `RwLock`,
/// Valkey snapshot caching, and normalized `PostgreSQL` persistence.
pub struct PortalUserStore {
    directory: RwLock<UserDirectory>,
    prefs_mem: RwLock<BTreeMap<(String, String), String>>,
    home_tabs_mem: RwLock<BTreeMap<(String, String), String>>,
    valkey: Arc<dyn ValkeyBackend>,
    pg: Arc<dyn PgBackend>,
}

impl PortalUserStore {
    /// Initializes the store by rehydrating from `PostgreSQL` (if populated),
    /// falling back to Valkey, and applying `PORTICO_USERS_FILE` if configured.
    #[must_use]
    pub fn initialize(valkey: Arc<dyn ValkeyBackend>, pg: Arc<dyn PgBackend>) -> Self {
        let mut dir = load_users_from_pg(pg.as_ref()).unwrap_or_default();

        if dir.is_empty()
            && let Ok(Some(raw_snapshot)) = valkey.get(VALKEY_USERS_KEY)
        {
            let _ = dir.load_json_str(&raw_snapshot);
        }

        let store = Self {
            directory: RwLock::new(dir),
            prefs_mem: RwLock::new(BTreeMap::new()),
            home_tabs_mem: RwLock::new(BTreeMap::new()),
            valkey,
            pg,
        };

        if let Ok(path) = std::env::var(ENV_USERS_FILE) {
            let trimmed = path.trim();
            if !trimmed.is_empty()
                && let Ok(raw_file) = std::fs::read_to_string(trimmed)
            {
                let _ = store.replace_from_json_and_persist(&raw_file);
            }
        }

        store
    }

    /// Idempotently seeds the directory from `raw_json` when empty and persists to Valkey + `PostgreSQL`.
    ///
    /// # Errors
    /// Returns [`UserIdentityError`] if `raw_json` fails validation or contains duplicate/poor-taste initials.
    pub fn seed_from_json_and_persist(&self, raw_json: &str) -> Result<usize, UserIdentityError> {
        let is_empty = self
            .directory
            .read()
            .expect("user directory lock poisoned")
            .is_empty();
        if !is_empty {
            return Ok(self.len());
        }
        self.replace_from_json_and_persist(raw_json)
    }

    /// Parses, validates, replaces the in-memory user directory, and persists to Valkey + `PostgreSQL`.
    ///
    /// # Errors
    /// Returns [`UserIdentityError`] if `raw_json` fails validation; existing state is left untouched.
    pub fn replace_from_json_and_persist(
        &self,
        raw_json: &str,
    ) -> Result<usize, UserIdentityError> {
        let mut incoming = UserDirectory::new();
        incoming.load_json_str(raw_json)?;
        let count = incoming.len();
        self.commit_directory(incoming);
        Ok(count)
    }

    /// Ensures any dev principals or taxonomy assignments not already present in the directory
    /// are registered with validated full names and unique profanity-safe initials.
    pub fn hydrate_missing_from_principals_and_taxonomy(
        &self,
        dev_principals: &[DevPrincipalSpec],
        taxonomy: &DomainTaxonomyRegistry,
    ) {
        let mut changed = false;
        let snapshot_to_persist = {
            let mut guard = self
                .directory
                .write()
                .expect("user directory lock poisoned");

            for spec in dev_principals {
                let slug = spec.resolved.principal_slug.trim().to_ascii_lowercase();
                if slug.is_empty() || guard.resolve_by_slug(&slug).is_some() {
                    continue;
                }
                let is_agent = spec.resolved.principal.is_agent();
                let cleaned_name = strip_parenthetical(&spec.resolved.display_name);
                if let Some(full_name) = parse_or_fallback_full_name(&cleaned_name, &slug) {
                    let seed = deterministic_seed(&slug);
                    let taken = guard.taken_initials();
                    let initials = if !spec.resolved.initials.trim().is_empty()
                        && let Ok(parsed) = UserInitials::parse(&spec.resolved.initials)
                        && !taken.contains(&parsed)
                    {
                        parsed
                    } else {
                        UserInitials::generate_unique_with_seed(&full_name, &taken, Some(3), seed)
                            .expect("initials generator produces valid unique initials")
                    };
                    let roles: Vec<String> = spec
                        .resolved
                        .subject_roles
                        .iter()
                        .map(|r| r.as_str().to_owned())
                        .collect();
                    let _ = guard.register(UserProfileRecord {
                        principal_slug: slug,
                        full_name,
                        initials,
                        is_agent,
                        title: spec.resolved.role_display_label(),
                        department: spec.resolved.scope.label(),
                        email: String::new(),
                        roles,
                    });
                    changed = true;
                }
            }

            for assignment in taxonomy.assignments() {
                let slug = assignment.principal_slug.trim().to_ascii_lowercase();
                if slug.is_empty() || guard.resolve_by_slug(&slug).is_some() {
                    continue;
                }
                if let Some(full_name) = parse_or_fallback_full_name(&assignment.display_name, &slug)
                {
                    let seed = deterministic_seed(&slug);
                    let taken = guard.taken_initials();
                    if let Ok(initials) =
                        UserInitials::generate_unique_with_seed(&full_name, &taken, Some(3), seed)
                    {
                        let _ = guard.register(UserProfileRecord {
                            principal_slug: slug,
                            full_name,
                            initials,
                            is_agent: false,
                            title: crate::principal::format_role_badge_label(
                                assignment.binding.role_str(),
                            ),
                            department: taxonomy
                                .scope_for_binding(&assignment.binding)
                                .map_or_else(String::new, |s| s.label()),
                            email: String::new(),
                            roles: vec![assignment.binding.role_str().to_owned()],
                        });
                        changed = true;
                    }
                }
            }

            changed.then(|| guard.clone())
        };

        if let Some(dir) = snapshot_to_persist {
            self.persist_directory(&dir);
        }
    }

    fn commit_directory(&self, incoming: UserDirectory) {
        self.persist_directory(&incoming);
        let mut guard = self
            .directory
            .write()
            .expect("user directory lock poisoned");
        *guard = incoming;
    }

    fn persist_directory(&self, dir: &UserDirectory) {
        let snapshot_json = dir.to_json_string();
        let _ = self.valkey.set(VALKEY_USERS_KEY, &snapshot_json, None);
        let stmts = build_users_pg_upsert_statements(dir);
        let _ = self.pg.execute_tx(USERS_SCHEMA, stmts, Vec::new());
    }

    /// Number of registered users.
    #[must_use]
    pub fn len(&self) -> usize {
        self.directory
            .read()
            .expect("user directory lock poisoned")
            .len()
    }

    /// Returns `true` when no users have been registered yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a cloned snapshot of the underlying [`UserDirectory`].
    #[must_use]
    pub fn snapshot(&self) -> UserDirectory {
        self.directory
            .read()
            .expect("user directory lock poisoned")
            .clone()
    }

    /// Returns all users sorted by full name.
    #[must_use]
    pub fn list_users(&self) -> Vec<UserProfileRecord> {
        self.directory
            .read()
            .expect("user directory lock poisoned")
            .list()
            .into_iter()
            .cloned()
            .collect()
    }

    /// Looks up a user by exact `principal_slug` (case-insensitive).
    #[must_use]
    pub fn get_by_slug(&self, slug: &str) -> Option<UserProfileRecord> {
        self.directory
            .read()
            .expect("user directory lock poisoned")
            .resolve_by_slug(slug)
            .cloned()
    }

    /// Resolves a user by slug, initials (`JXB` / `@jxb`), hyphenated full name (`@Jack-Brewer`),
    /// or spaced full name (`"Jack Brewer"`).
    #[must_use]
    pub fn resolve_any(&self, query: &str) -> Option<UserProfileRecord> {
        self.directory
            .read()
            .expect("user directory lock poisoned")
            .resolve_any(query)
            .cloned()
    }

    /// Returns the user's uppercase initials (e.g. `"JXB"`), if registered.
    #[must_use]
    pub fn initials_for(&self, slug_or_name: &str) -> Option<String> {
        self.resolve_any(slug_or_name)
            .map(|u| u.initials.as_str().to_owned())
    }

    /// Formats an identifier as the user's full name (e.g. `"Jack Brewer"`),
    /// falling back to the cleaned input when unregistered.
    #[must_use]
    pub fn format_full_name(&self, slug_or_name: &str) -> String {
        let trimmed = slug_or_name.trim().trim_start_matches('@');
        if trimmed.is_empty() {
            return String::new();
        }
        self.resolve_any(trimmed)
            .map_or_else(|| trimmed.to_owned(), |u| u.display_full())
    }

    /// Formats an identifier as compact initials (e.g. `"JXB"`),
    /// falling back to the cleaned input when unregistered.
    #[must_use]
    pub fn format_initials(&self, slug_or_name: &str) -> String {
        let trimmed = slug_or_name.trim().trim_start_matches('@');
        if trimmed.is_empty() {
            return String::new();
        }
        self.resolve_any(trimmed)
            .map_or_else(|| trimmed.to_owned(), |u| u.display_initials().to_owned())
    }

    /// Formats an identifier as `"Full Name (INITIALS)"` (e.g. `"Jack Brewer (JXB)"`),
    /// falling back to the cleaned input when unregistered.
    #[must_use]
    pub fn format_full_with_initials(&self, slug_or_name: &str) -> String {
        let trimmed = slug_or_name.trim().trim_start_matches('@');
        if trimmed.is_empty() {
            return String::new();
        }
        self.resolve_any(trimmed)
            .map_or_else(|| trimmed.to_owned(), |u| u.display_full_with_initials())
    }

    /// Formats an identifier as its `@initials` mention token (e.g. `"@jxb"`).
    #[must_use]
    pub fn format_mention_initials(&self, slug_or_name: &str) -> String {
        let trimmed = slug_or_name.trim().trim_start_matches('@');
        if trimmed.is_empty() {
            return String::new();
        }
        self.resolve_any(trimmed).map_or_else(
            || format!("@{trimmed}"),
            |u| u.mention_by_initials(),
        )
    }

    /// Formats an identifier as its `@First-Last` mention token (e.g. `"@Jack-Brewer"`).
    #[must_use]
    pub fn format_mention_full_name(&self, slug_or_name: &str) -> String {
        let trimmed = slug_or_name.trim().trim_start_matches('@');
        if trimmed.is_empty() {
            return String::new();
        }
        self.resolve_any(trimmed).map_or_else(
            || format!("@{trimmed}"),
            |u| u.mention_by_full_name(),
        )
    }
    /// Loads persisted user preferences JSON using Valkey -> `PostgreSQL` -> in-memory fallback.
    #[must_use]
    pub fn load_preferences_json(
        &self,
        valkey_key: &str,
        tenant_id: &str,
        principal_slug: &str,
    ) -> Option<String> {
        if let Some(raw) = load_user_preferences_json(
            self.pg.as_ref(),
            self.valkey.as_ref(),
            valkey_key,
            tenant_id,
            principal_slug,
        ) {
            return Some(raw);
        }
        let raw = self
            .prefs_mem
            .read()
            .expect("user prefs lock poisoned")
            .get(&(tenant_id.to_owned(), principal_slug.to_owned()))
            .cloned()?;
        let _ = self.valkey.set(valkey_key, &raw, None);
        Some(raw)
    }

    /// Persists user preferences JSON to `PostgreSQL`, Valkey, and the in-memory store.
    ///
    /// # Errors
    /// Returns an error string if both `PostgreSQL` and Valkey fail to persist.
    pub fn save_preferences_json(
        &self,
        valkey_key: &str,
        tenant_id: &str,
        principal_slug: &str,
        encoded_json: &str,
        updated_at_unix: u64,
    ) -> Result<(), String> {
        self.prefs_mem
            .write()
            .expect("user prefs lock poisoned")
            .insert(
                (tenant_id.to_owned(), principal_slug.to_owned()),
                encoded_json.to_owned(),
            );
        save_user_preferences_json(
            self.pg.as_ref(),
            self.valkey.as_ref(),
            valkey_key,
            tenant_id,
            principal_slug,
            encoded_json,
            updated_at_unix,
        )
    }

    /// Loads persisted custom Home tabs JSON using Valkey -> `PostgreSQL` -> in-memory fallback.
    #[must_use]
    pub fn load_home_tabs_json(
        &self,
        valkey_key: &str,
        tenant_id: &str,
        principal_slug: &str,
    ) -> Option<String> {
        if let Some(raw) = load_user_home_tabs_json(
            self.pg.as_ref(),
            self.valkey.as_ref(),
            valkey_key,
            tenant_id,
            principal_slug,
        ) {
            return Some(raw);
        }
        let raw = self
            .home_tabs_mem
            .read()
            .expect("user home_tabs lock poisoned")
            .get(&(tenant_id.to_owned(), principal_slug.to_owned()))
            .cloned()?;
        let _ = self.valkey.set(valkey_key, &raw, None);
        Some(raw)
    }

    /// Persists custom Home tabs JSON to `PostgreSQL`, Valkey, and the in-memory store.
    pub fn save_home_tabs_json(
        &self,
        valkey_key: &str,
        tenant_id: &str,
        principal_slug: &str,
        encoded_json: &str,
        updated_at_unix: u64,
    ) {
        self.home_tabs_mem
            .write()
            .expect("user home_tabs lock poisoned")
            .insert(
                (tenant_id.to_owned(), principal_slug.to_owned()),
                encoded_json.to_owned(),
            );
        save_user_home_tabs_json(
            self.pg.as_ref(),
            self.valkey.as_ref(),
            valkey_key,
            tenant_id,
            principal_slug,
            encoded_json,
            updated_at_unix,
        );
    }
}

fn strip_parenthetical(raw: &str) -> String {
    raw.split('(').next().unwrap_or(raw).trim().to_owned()
}

fn parse_or_fallback_full_name(display_name: &str, slug: &str) -> Option<FullName> {
    if let Ok(parsed) = FullName::parse(display_name) {
        return Some(parsed);
    }
    let clean_slug = slug
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>();
    if clean_slug.is_empty() {
        return None;
    }
    let mut chars = clean_slug.chars();
    let first = chars.next().map_or_else(
        || "Portal".to_owned(),
        |c| format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
    );
    FullName::from_parts(&first, "User").ok()
}

fn deterministic_seed(slug: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in slug.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn load_users_from_pg(pg: &dyn PgBackend) -> Option<UserDirectory> {
    let rows = pg
        .query_rows(
            USERS_SCHEMA,
            "SELECT principal_slug, first_name, last_name, initials, title, department, email, is_agent, roles_json \
             FROM portico_kernel.users ORDER BY principal_slug ASC",
            &[],
        )
        .ok()?;
    if rows.is_empty() {
        return None;
    }

    let mut dir = UserDirectory::new();
    for row in rows {
        let slug = row.first().and_then(Option::as_deref)?.trim().to_owned();
        let first_name = row.get(1).and_then(Option::as_deref)?.trim();
        let last_name = row.get(2).and_then(Option::as_deref)?.trim();
        let initials_raw = row.get(3).and_then(Option::as_deref)?.trim();
        let title = row
            .get(4)
            .and_then(Option::as_deref)
            .unwrap_or("")
            .to_owned();
        let department = row
            .get(5)
            .and_then(Option::as_deref)
            .unwrap_or("")
            .to_owned();
        let email = row
            .get(6)
            .and_then(Option::as_deref)
            .unwrap_or("")
            .to_owned();
        let is_agent = row
            .get(7)
            .and_then(Option::as_deref)
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "t" | "1"));
        let roles: Vec<String> = row
            .get(8)
            .and_then(Option::as_deref)
            .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
            .unwrap_or_default();

        let Ok(full_name) = FullName::from_parts(first_name, last_name) else {
            continue;
        };
        let initials = if is_agent {
            UserInitials::parse(initials_raw)
        } else {
            UserInitials::parse_for_name(initials_raw, &full_name)
        };
        if let Ok(initials) = initials {
            let _ = dir.register(UserProfileRecord {
                principal_slug: slug,
                full_name,
                initials,
                is_agent,
                title,
                department,
                email,
                roles,
            });
        }
    }

    (!dir.is_empty()).then_some(dir)
}

fn build_users_pg_upsert_statements(dir: &UserDirectory) -> Vec<(String, Vec<SqlParam>)> {
    let users = dir.list();
    let mut stmts = Vec::with_capacity(1 + users.len());
    stmts.push((CREATE_USERS_TABLE_SQL.to_owned(), Vec::new()));
    for user in users {
        let roles_json =
            serde_json::to_string(&user.roles).unwrap_or_else(|_| "[]".to_owned());
        stmts.push((
            UPSERT_USER_SQL.to_owned(),
            vec![
                SqlParam::Str(user.principal_slug.clone()),
                SqlParam::Str(user.full_name.first_name().to_owned()),
                SqlParam::Str(user.full_name.last_name().to_owned()),
                SqlParam::Str(user.initials.as_str().to_owned()),
                SqlParam::Str(user.title.clone()),
                SqlParam::Str(user.department.clone()),
                SqlParam::Str(user.email.clone()),
                SqlParam::Bool(user.is_agent),
                SqlParam::Str(roles_json),
            ],
        ));
    }
    stmts
}

/// Loads persisted user preferences JSON from Valkey first, falling back to
/// `PostgreSQL` (`portico_kernel.user_preferences`) and warming Valkey on cache miss.
#[must_use]
pub(crate) fn load_user_preferences_json(
    pg: &dyn PgBackend,
    valkey: &dyn ValkeyBackend,
    valkey_key: &str,
    tenant_id: &str,
    principal_slug: &str,
) -> Option<String> {
    if let Ok(Some(cached)) = valkey.get(valkey_key) {
        return Some(cached);
    }
    let rows = pg
        .query_rows(
            USERS_SCHEMA,
            SELECT_USER_PREFS_SQL,
            &[
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(principal_slug.to_owned()),
            ],
        )
        .ok()?;
    let raw = rows
        .first()
        .and_then(|row| row.first())
        .and_then(Option::as_deref)
        .map(str::to_owned)?;
    let _ = valkey.set(valkey_key, &raw, None);
    Some(raw)
}

/// Persists user preferences JSON to both `PostgreSQL` (`portico_kernel.user_preferences`)
/// and Valkey.
///
/// # Errors
/// Returns an error string if both Valkey and `PostgreSQL` fail to persist the update.
pub(crate) fn save_user_preferences_json(
    pg: &dyn PgBackend,
    valkey: &dyn ValkeyBackend,
    valkey_key: &str,
    tenant_id: &str,
    principal_slug: &str,
    encoded_json: &str,
    updated_at_unix: u64,
) -> Result<(), String> {
    let stmts = vec![
        (CREATE_USER_PREFS_TABLE_SQL.to_owned(), Vec::new()),
        (
            UPSERT_USER_PREFS_SQL.to_owned(),
            vec![
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(principal_slug.to_owned()),
                SqlParam::Str(encoded_json.to_owned()),
                SqlParam::Int(i64::try_from(updated_at_unix).unwrap_or(i64::MAX)),
            ],
        ),
    ];
    let pg_res = pg.execute_tx(USERS_SCHEMA, stmts, Vec::new());
    let vk_res = valkey.set(valkey_key, encoded_json, None);
    match (pg_res, vk_res) {
        (Err(pg_err), Err(vk_err)) => Err(format!("pg={pg_err}; valkey={vk_err}")),
        _ => Ok(()),
    }
}

/// Loads persisted custom Home tabs JSON from Valkey first, falling back to
/// `PostgreSQL` (`portico_kernel.user_home_tabs`) and warming Valkey on cache miss.
#[must_use]
pub(crate) fn load_user_home_tabs_json(
    pg: &dyn PgBackend,
    valkey: &dyn ValkeyBackend,
    valkey_key: &str,
    tenant_id: &str,
    principal_slug: &str,
) -> Option<String> {
    if let Ok(Some(cached)) = valkey.get(valkey_key) {
        return Some(cached);
    }
    let rows = pg
        .query_rows(
            USERS_SCHEMA,
            SELECT_USER_HOME_TABS_SQL,
            &[
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(principal_slug.to_owned()),
            ],
        )
        .ok()?;
    let raw = rows
        .first()
        .and_then(|row| row.first())
        .and_then(Option::as_deref)
        .map(str::to_owned)?;
    let _ = valkey.set(valkey_key, &raw, None);
    Some(raw)
}

/// Persists custom Home tabs JSON to both `PostgreSQL` (`portico_kernel.user_home_tabs`)
/// and Valkey.
pub(crate) fn save_user_home_tabs_json(
    pg: &dyn PgBackend,
    valkey: &dyn ValkeyBackend,
    valkey_key: &str,
    tenant_id: &str,
    principal_slug: &str,
    encoded_json: &str,
    updated_at_unix: u64,
) {
    let stmts = vec![
        (CREATE_USER_HOME_TABS_TABLE_SQL.to_owned(), Vec::new()),
        (
            UPSERT_USER_HOME_TABS_SQL.to_owned(),
            vec![
                SqlParam::Str(tenant_id.to_owned()),
                SqlParam::Str(principal_slug.to_owned()),
                SqlParam::Str(encoded_json.to_owned()),
                SqlParam::Int(i64::try_from(updated_at_unix).unwrap_or(i64::MAX)),
            ],
        ),
    ];
    let _ = pg.execute_tx(USERS_SCHEMA, stmts, Vec::new());
    let _ = valkey.set(valkey_key, encoded_json, None);
}

fn user_record_to_json(user: &UserProfileRecord) -> serde_json::Value {
    serde_json::json!({
        "principal_slug": user.principal_slug,
        "first_name": user.full_name.first_name(),
        "last_name": user.full_name.last_name(),
        "full_name": user.full_name.full_name(),
        "display_name": user.display_full(),
        "display_with_initials": user.display_full_with_initials(),
        "initials": user.initials.as_str(),
        "mention_initials": user.mention_by_initials(),
        "mention_full_name": user.mention_by_full_name(),
        "title": user.title,
        "department": user.department,
        "email": user.email,
        "is_agent": user.is_agent,
        "roles": user.roles,
    })
}

/// `GET /api/users` — returns the complete portal user directory (full names, unique initials,
/// and supported `@initials` / `@First-Last` mention handles).
pub async fn api_users_list(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let users: Vec<serde_json::Value> = state
        .users()
        .list_users()
        .iter()
        .map(user_record_to_json)
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug,
        "initials": resolved.initials,
        "count": users.len(),
        "users": users,
    }))
    .into_response()
}

/// `GET /api/user/profile` — returns the active user's profile identity, initials,
/// persisted preferences, and persisted custom Home tabs.
pub async fn api_user_profile_get(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let resolved = match state.resolve_request_principal_with_tenant(
        &headers,
        q.principal.as_deref(),
        q.tenant.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => return jwt_unauthorized_json(&err),
    };
    let record = state.users().get_by_slug(&resolved.principal_slug);
    let prefs = load_user_preferences_for(&state, &resolved);
    let saved_tabs = load_sanitized_home_tabs(&state, &resolved);
    let report = state.backend_report();
    let storage_driver = format!("{}+{}", report.postgres.driver, report.valkey.driver);

    let mention_initials = record.as_ref().map_or_else(
        || format!("@{}", resolved.initials.to_ascii_lowercase()),
        UserProfileRecord::mention_by_initials,
    );
    let mention_full_name = record.as_ref().map_or_else(
        || format!("@{}", resolved.display_name.replace(' ', "-")),
        UserProfileRecord::mention_by_full_name,
    );

    Json(serde_json::json!({
        "ok": true,
        "principal": resolved.principal_slug,
        "tenant_id": resolved.tenant_id,
        "read_only": resolved.read_only,
        "storage_driver": storage_driver,
        "profile": {
            "principal_slug": resolved.principal_slug,
            "full_name": record.as_ref().map_or_else(|| resolved.display_name.clone(), UserProfileRecord::display_full),
            "first_name": record.as_ref().map(|u| u.full_name.first_name().to_owned()).unwrap_or_default(),
            "last_name": record.as_ref().map(|u| u.full_name.last_name().to_owned()).unwrap_or_default(),
            "initials": resolved.initials,
            "mention_initials": mention_initials,
            "mention_full_name": mention_full_name,
            "title": record.as_ref().map_or_else(|| resolved.role_display_label(), |u| u.title.clone()),
            "department": record.as_ref().map_or_else(|| resolved.scope.label(), |u| u.department.clone()),
            "email": record.as_ref().map(|u| u.email.clone()).unwrap_or_default(),
            "role_label": resolved.role_display_label(),
            "scope_label": resolved.scope.label(),
        },
        "preferences": prefs,
        "home_tabs": saved_tabs,
    }))
    .into_response()
}

/// `GET /profile` — User Profile, Saved Preferences & Saved Home Page Tabs screen (pure-Roc SSR).
pub async fn page_user_profile(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let ctx = state.resolve_page_context(&headers, q.principal.as_deref(), q.tenant.as_deref());
    let resolved = ctx.resolved();
    let record = state.users().get_by_slug(&resolved.principal_slug);
    let prefs = load_user_preferences_for(&state, resolved);
    let saved_tabs = load_sanitized_home_tabs(&state, resolved);
    let report = state.backend_report();
    let storage_driver = format!("{}+{}", report.postgres.driver, report.valkey.driver);

    let full_name = record.as_ref().map_or_else(
        || resolved.display_name.clone(),
        UserProfileRecord::display_full,
    );
    let initials = if resolved.initials.is_empty() {
        record
            .as_ref()
            .map_or_else(String::new, |u| u.initials.as_str().to_owned())
    } else {
        resolved.initials.clone()
    };
    let mention_initials = record.as_ref().map_or_else(
        || format!("@{}", initials.to_ascii_lowercase()),
        UserProfileRecord::mention_by_initials,
    );
    let mention_full_name = record.as_ref().map_or_else(
        || format!("@{}", full_name.replace(' ', "-")),
        UserProfileRecord::mention_by_full_name,
    );
    let home_href = ctx.href("/home").into_string();
    let tab_items: Vec<UserProfileTabItem> = saved_tabs
        .iter()
        .map(|tab| UserProfileTabItem {
            tab_id: tab.id.clone(),
            title: tab.title.clone(),
            tile_count: tab.tiles.len() as u64,
            open_href: ctx.href_with_params("/home", &[("tab", &tab.id)]).into_string(),
        })
        .collect();

    let body_html = render_user_profile_page_html(UserProfilePageModel {
        principal_slug: resolved.principal_slug.clone(),
        full_name: full_name.clone(),
        initials: initials.clone(),
        mention_initials,
        mention_full_name,
        title: record
            .as_ref()
            .map_or_else(|| resolved.role_display_label(), |u| u.title.clone()),
        department: record
            .as_ref()
            .map_or_else(|| resolved.scope.label(), |u| u.department.clone()),
        email: record.as_ref().map(|u| u.email.clone()).unwrap_or_default(),
        role_label: resolved.role_display_label(),
        scope_label: resolved.scope.label(),
        tenant_id: resolved.tenant_id.clone(),
        read_only: resolved.read_only,
        theme: prefs.theme,
        density: prefs.density,
        locale: prefs.locale,
        timezone: prefs.timezone,
        default_catalog_density: prefs.default_catalog_density,
        default_marketplace_view: prefs.default_marketplace_view,
        default_home_tab: prefs.default_home_tab,
        sidebar_collapsed: prefs.sidebar_collapsed,
        notify_mentions: prefs.notify_mentions,
        notify_email_digest: prefs.notify_email_digest,
        home_href,
        saved_tabs: tab_items,
        pinned_count: prefs.pinned.len() as u64,
        recents_count: prefs.recents.len() as u64,
        storage_driver,
    });

    let dynamic_crumb = if initials.is_empty() {
        full_name.clone()
    } else {
        format!("{full_name} ({initials})")
    };

    state
        .render_shell_html(
            resolved,
            "/profile",
            &format!("Profile — {full_name}"),
            "Account",
            "Profile",
            &dynamic_crumb,
            CompositionPolicy::Fixed,
            None,
            &body_html,
        )
        .into_response()
}
