//! Strongly-typed Enterprise User Identity, Unique 3–4 Character Initials,
//! Profanity/Poor-Taste Guard, and Canonical User Directory (`portico-core`).
//!
//! Enforces parse-don't-validate invariants at domain boundaries:
//! - [`FullName`]: guarantees both first name and last name are present (no ambiguous bare first names).
//! - [`UserInitials`]: 3 or 4 uppercase ASCII letters where the first character is the first letter
//!   of the user's first name, the final character is the first letter of the user's last name,
//!   and the 1 or 2 middle characters are randomly generated to guarantee global uniqueness while
//!   rejecting poor-taste / profane / offensive combinations (e.g. `SEX`, `DICK`, `CUM`).
//! - [`UserDirectory`]: canonical in-memory registry enforcing unique initials across all users and
//!   resolving `@initials` (e.g. `@jxb`), `@First-Last` (e.g. `@Jack-Brewer`), full names, and slugs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{BuildHasher, Hasher};

use crate::json::JsonValue;

/// Domain errors for user identity parsing, initials generation, and directory registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserIdentityError {
    EmptyName,
    MissingLastName(String),
    InvalidNameInitial(String),
    EmptyPrincipalSlug,
    InvalidInitialsLength(String),
    InvalidInitialsCharset(String),
    InitialsNameMismatch {
        initials: String,
        expected_first: char,
        expected_last: char,
    },
    InitialsInPoorTaste(String),
    DuplicateInitials {
        initials: String,
        existing_slug: String,
    },
    InitialsExhausted {
        first_initial: char,
        last_initial: char,
    },
    InvalidJson(String),
}

impl fmt::Display for UserIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => write!(f, "user full name cannot be empty"),
            Self::MissingLastName(raw) => write!(
                f,
                "user name '{raw}' must include both first and last name (no ambiguous first-name-only identities)"
            ),
            Self::InvalidNameInitial(raw) => write!(
                f,
                "user name '{raw}' must start first and last name with ASCII alphabetic letters"
            ),
            Self::EmptyPrincipalSlug => write!(f, "principal slug cannot be empty"),
            Self::InvalidInitialsLength(raw) => write!(
                f,
                "user initials '{raw}' must be 3 or 4 uppercase ASCII letters"
            ),
            Self::InvalidInitialsCharset(raw) => write!(
                f,
                "user initials '{raw}' must contain only ASCII letters A-Z"
            ),
            Self::InitialsNameMismatch {
                initials,
                expected_first,
                expected_last,
            } => write!(
                f,
                "user initials '{initials}' must start with '{expected_first}' and end with '{expected_last}'"
            ),
            Self::InitialsInPoorTaste(raw) => write!(
                f,
                "user initials '{raw}' rejected by poor-taste/profanity filter"
            ),
            Self::DuplicateInitials {
                initials,
                existing_slug,
            } => write!(
                f,
                "user initials '{initials}' already assigned to principal '{existing_slug}'"
            ),
            Self::InitialsExhausted {
                first_initial,
                last_initial,
            } => write!(
                f,
                "all unique valid 3-4 character initials exhausted for ({first_initial}, {last_initial})"
            ),
            Self::InvalidJson(msg) => write!(f, "invalid user directory json: {msg}"),
        }
    }
}

impl std::error::Error for UserIdentityError {}

/// Validated human full name requiring both a non-empty first name and last name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FullName {
    first_name: String,
    last_name: String,
}

fn first_ascii_alpha(segment: &str) -> Option<char> {
    segment
        .chars()
        .find(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
}

impl FullName {
    /// Parses a full name string such as `"Jack Brewer"`, `"Mei-Ling Zhou"`, or `"Liam O'Connor"`.
    pub fn parse(raw: &str) -> Result<Self, UserIdentityError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(UserIdentityError::EmptyName);
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 2 {
            return Err(UserIdentityError::MissingLastName(trimmed.to_owned()));
        }
        let first = tokens[0];
        let last = tokens[1..].join(" ");
        Self::from_parts(first, &last)
    }

    /// Constructs a validated [`FullName`] from explicit first and last name segments.
    pub fn from_parts(first: &str, last: &str) -> Result<Self, UserIdentityError> {
        let first_clean: String = first.split_whitespace().collect::<Vec<_>>().join(" ");
        let last_clean: String = last.split_whitespace().collect::<Vec<_>>().join(" ");
        if first_clean.is_empty() {
            return Err(UserIdentityError::EmptyName);
        }
        if last_clean.is_empty() {
            return Err(UserIdentityError::MissingLastName(first_clean));
        }
        if first_ascii_alpha(&first_clean).is_none() || first_ascii_alpha(&last_clean).is_none() {
            return Err(UserIdentityError::InvalidNameInitial(format!(
                "{first_clean} {last_clean}"
            )));
        }
        Ok(Self {
            first_name: first_clean,
            last_name: last_clean,
        })
    }

    #[must_use]
    pub fn first_name(&self) -> &str {
        &self.first_name
    }

    #[must_use]
    pub fn last_name(&self) -> &str {
        &self.last_name
    }

    /// Canonical display string (`"Jack Brewer"`).
    #[must_use]
    pub fn full_name(&self) -> String {
        format!("{} {}", self.first_name, self.last_name)
    }

    /// Hyphenated mention slug (`"Jack-Brewer"`), used for `@Jack-Brewer` mentions.
    #[must_use]
    pub fn mention_slug(&self) -> String {
        self.full_name()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("-")
    }

    /// First uppercase ASCII letter of the user's first name (`'J'` for `"Jack Brewer"`).
    #[must_use]
    pub fn first_initial(&self) -> char {
        first_ascii_alpha(&self.first_name).expect("validated FullName always has first initial")
    }

    /// First uppercase ASCII letter of the user's last name (`'B'` for `"Jack Brewer"`).
    /// For multi-word surnames (e.g. `"van der Berg"`), uses the final word's leading initial
    /// when a surname prefix is present, or the leading initial of the last name segment.
    #[must_use]
    pub fn last_initial(&self) -> char {
        let primary_last = self
            .last_name
            .split_whitespace()
            .next_back()
            .unwrap_or(&self.last_name);
        first_ascii_alpha(primary_last)
            .or_else(|| first_ascii_alpha(&self.last_name))
            .expect("validated FullName always has last initial")
    }
}

impl fmt::Display for FullName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.first_name, self.last_name)
    }
}

/// Curated 3-letter and 4-letter profanity, anatomical, sexual, slur, drug, and poor-taste
/// blocklist. Any candidate whose full value matches an entry, OR any 4-letter candidate containing
/// a blocked 3-letter substring, is rejected by [`is_initials_in_poor_taste`].
const BLOCKED_3_LETTER: &[&str] = &[
    "ANAL", "ASS", "BUM", "COC", "COK", "CON", "CUM", "CNT", "DIK", "DIC", "DUM", "FAG", "FAP",
    "FAT", "FUC", "FUK", "GAY", "GOD", "GUT", "HAG", "HIV", "HOE", "JAP", "JIZ", "JEW", "KIK",
    "KKK", "KUM", "LSD", "NIG", "NOB", "NUT", "PCP", "PEE", "PIG", "PIS", "POO", "POX", "PRN",
    "PUB", "PUS", "RAT", "RET", "RIM", "ROT", "SCU", "SEX", "SHT", "SIN", "SOB", "STD", "SUC",
    "SUK", "THC", "TIT", "TWT", "VAG", "WET", "WOP", "WTF", "XXX",
];

const BLOCKED_4_LETTER: &[&str] = &[
    "ANAL", "ANUS", "ARSE", "ASSH", "BAST", "BICH", "BINT", "BOOB", "BRAT", "BUMS", "BUTT", "CHIN",
    "CLIT", "COCK", "COON", "CRAP", "CUMS", "CUNT", "DAMN", "DICK", "DIKE", "DILD", "DOPE", "DUMB",
    "DUNG", "DYKE", "FAGS", "FART", "FCUK", "FEEL", "FELT", "FIST", "FOUL", "FUCK", "FUKS", "GASH",
    "GAYS", "GOOK", "GORE", "HATE", "HECK", "HELL", "HERP", "HOES", "HOMO", "HUMP", "JAPS", "JERK",
    "JISM", "JIZZ", "KIKE", "KILL", "KINK", "KNOB", "KUNT", "LEWD", "LUST", "METH", "MILF", "MUFF",
    "NAZI", "NIGA", "NIGG", "NUDE", "ORGY", "PAIN", "PEEN", "PISS", "POOP", "PORN", "PRCK", "PRIK",
    "PUBE", "PUKE", "PUSS", "RAPE", "SCAT", "SCUM", "SEXY", "SHAG", "SHAT", "SHIT", "SHIZ", "SICK",
    "SKNK", "SLAG", "SLUT", "SMUT", "SNOT", "SPIC", "SPIK", "SUCK", "SUKS", "TARD", "TITS", "TITT",
    "TURD", "TWAT", "URIN", "VAGI", "WANK", "WEED", "WHOR", "WOPS", "YANK",
];

/// Returns `true` if `candidate` (3 or 4 ASCII letters, any case) is profane, offensive, or
/// otherwise in poor taste.
#[must_use]
pub fn is_initials_in_poor_taste(candidate: &str) -> bool {
    let upper = candidate.trim().to_ascii_uppercase();
    if BLOCKED_3_LETTER.contains(&upper.as_str()) || BLOCKED_4_LETTER.contains(&upper.as_str()) {
        return true;
    }
    if upper.len() == 4 {
        let prefix3 = &upper[0..3];
        let suffix3 = &upper[1..4];
        if BLOCKED_3_LETTER.contains(&prefix3) || BLOCKED_3_LETTER.contains(&suffix3) {
            return true;
        }
    }
    false
}

/// Validated 3- or 4-character unique enterprise user initials (e.g. `JXB`, `JAEB`, `JJEB`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UserInitials(String);

impl UserInitials {
    /// Parses and validates standalone 3–4 character initials (checking length, ASCII letters,
    /// and poor-taste/profanity rejection).
    pub fn parse(raw: &str) -> Result<Self, UserIdentityError> {
        let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
        if !(3..=4).contains(&trimmed.len()) {
            return Err(UserIdentityError::InvalidInitialsLength(trimmed.to_owned()));
        }
        if !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(UserIdentityError::InvalidInitialsCharset(trimmed.to_owned()));
        }
        let upper = trimmed.to_ascii_uppercase();
        if is_initials_in_poor_taste(&upper) {
            return Err(UserIdentityError::InitialsInPoorTaste(upper));
        }
        Ok(Self(upper))
    }

    /// Parses and validates initials against a [`FullName`], enforcing that the first character
    /// matches `name.first_initial()` and the final character matches `name.last_initial()`.
    pub fn parse_for_name(raw: &str, name: &FullName) -> Result<Self, UserIdentityError> {
        let parsed = Self::parse(raw)?;
        let expected_first = name.first_initial();
        let expected_last = name.last_initial();
        let bytes = parsed.0.as_bytes();
        let actual_first = bytes[0] as char;
        let actual_last = bytes[bytes.len() - 1] as char;
        if actual_first != expected_first || actual_last != expected_last {
            return Err(UserIdentityError::InitialsNameMismatch {
                initials: parsed.0,
                expected_first,
                expected_last,
            });
        }
        Ok(parsed)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Lowercase `@initials` mention token (e.g. `"@jxb"`).
    #[must_use]
    pub fn mention_token(&self) -> String {
        format!("@{}", self.0.to_ascii_lowercase())
    }

    /// Generates globally unique, profanity-safe 3- or 4-character initials for `name` using
    /// randomized middle character(s), avoiding all entries in `existing`.
    pub fn generate_unique(
        name: &FullName,
        existing: &BTreeSet<Self>,
        prefer_len: Option<usize>,
    ) -> Result<Self, UserIdentityError> {
        let hasher_state = std::collections::hash_map::RandomState::new();
        let mut h = hasher_state.build_hasher();
        h.write(name.first_name().as_bytes());
        h.write(name.last_name().as_bytes());
        h.write_usize(existing.len());
        let seed = h.finish();
        Self::generate_unique_with_seed(name, existing, prefer_len, seed)
    }

    /// Deterministic seeded variant of [`Self::generate_unique`] (for reproducible unit tests and
    /// fixture generation). Uses `SplitMix64` to pick random middle letters and falls back to an
    /// exhaustive scan over all 3- and 4-letter candidates before returning `InitialsExhausted`.
    pub fn generate_unique_with_seed(
        name: &FullName,
        existing: &BTreeSet<Self>,
        prefer_len: Option<usize>,
        seed: u64,
    ) -> Result<Self, UserIdentityError> {
        let first = name.first_initial();
        let last = name.last_initial();
        let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);

        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let try_candidate = |cand: String| -> Option<Self> {
            let parsed = Self::parse(&cand).ok()?;
            if existing.contains(&parsed) {
                None
            } else {
                Some(parsed)
            }
        };

        let target_len = match prefer_len {
            Some(3) => 3,
            Some(4) => 4,
            _ => if (next_u64() & 1) == 0 { 3 } else { 4 },
        };

        // Phase 1: randomized probes of preferred length.
        for _ in 0..96 {
            let cand = if target_len == 3 {
                let m1 = (b'A' + (next_u64() % 26) as u8) as char;
                format!("{first}{m1}{last}")
            } else {
                let m1 = (b'A' + (next_u64() % 26) as u8) as char;
                let m2 = (b'A' + (next_u64() % 26) as u8) as char;
                format!("{first}{m1}{m2}{last}")
            };
            if let Some(valid) = try_candidate(cand) {
                return Ok(valid);
            }
        }

        // Phase 2: exhaustive fallback over 3-letter then 4-letter space (or vice versa) with
        // random starting offset so results stay evenly distributed.
        let start_a = (next_u64() % 26) as u8;
        let start_b = (next_u64() % 26) as u8;

        let search_3 = |existing: &BTreeSet<Self>| -> Option<Self> {
            for off in 0u8..26 {
                let m1 = (b'A' + ((start_a + off) % 26)) as char;
                let cand = format!("{first}{m1}{last}");
                if let Ok(parsed) = Self::parse(&cand)
                    && !existing.contains(&parsed)
                {
                    return Some(parsed);
                }
            }
            None
        };
        let search_4 = |existing: &BTreeSet<Self>| -> Option<Self> {
            for off1 in 0u8..26 {
                let m1 = (b'A' + ((start_a + off1) % 26)) as char;
                for off2 in 0u8..26 {
                    let m2 = (b'A' + ((start_b + off2) % 26)) as char;
                    let cand = format!("{first}{m1}{m2}{last}");
                    if let Ok(parsed) = Self::parse(&cand)
                        && !existing.contains(&parsed)
                    {
                        return Some(parsed);
                    }
                }
            }
            None
        };

        if target_len == 3 {
            if let Some(v) = search_3(existing) {
                return Ok(v);
            }
            if let Some(v) = search_4(existing) {
                return Ok(v);
            }
        } else {
            if let Some(v) = search_4(existing) {
                return Ok(v);
            }
            if let Some(v) = search_3(existing) {
                return Ok(v);
            }
        }

        Err(UserIdentityError::InitialsExhausted {
            first_initial: first,
            last_initial: last,
        })
    }
}

impl fmt::Display for UserInitials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical enterprise user identity profile stored in [`UserDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfileRecord {
    pub principal_slug: String,
    pub full_name: FullName,
    pub initials: UserInitials,
    pub is_agent: bool,
    pub title: String,
    pub department: String,
    pub email: String,
    pub roles: Vec<String>,
}

impl UserProfileRecord {
    /// Returns the user's full first and last name (`"Jack Brewer"`).
    #[must_use]
    pub fn display_full(&self) -> String {
        self.full_name.full_name()
    }

    /// Returns the user's unique 3–4 character initials (`"JXB"`).
    #[must_use]
    pub fn display_initials(&self) -> &str {
        self.initials.as_str()
    }

    /// Returns both full name and initials (`"Jack Brewer (JXB)"`).
    #[must_use]
    pub fn display_full_with_initials(&self) -> String {
        format!("{} ({})", self.full_name.full_name(), self.initials.as_str())
    }

    /// Returns `@initials` mention format (`"@jxb"`).
    #[must_use]
    pub fn mention_by_initials(&self) -> String {
        self.initials.mention_token()
    }

    /// Returns `@First-Last` mention format (`"@Jack-Brewer"`).
    #[must_use]
    pub fn mention_by_full_name(&self) -> String {
        format!("@{}", self.full_name.mention_slug())
    }

    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "principal_slug".to_owned(),
            JsonValue::String(self.principal_slug.clone()),
        );
        obj.insert(
            "first_name".to_owned(),
            JsonValue::String(self.full_name.first_name().to_owned()),
        );
        obj.insert(
            "last_name".to_owned(),
            JsonValue::String(self.full_name.last_name().to_owned()),
        );
        obj.insert(
            "full_name".to_owned(),
            JsonValue::String(self.full_name.full_name()),
        );
        obj.insert(
            "initials".to_owned(),
            JsonValue::String(self.initials.as_str().to_owned()),
        );
        obj.insert("is_agent".to_owned(), JsonValue::Bool(self.is_agent));
        obj.insert("title".to_owned(), JsonValue::String(self.title.clone()));
        obj.insert(
            "department".to_owned(),
            JsonValue::String(self.department.clone()),
        );
        obj.insert("email".to_owned(), JsonValue::String(self.email.clone()));
        obj.insert(
            "roles".to_owned(),
            JsonValue::Array(
                self.roles
                    .iter()
                    .map(|r| JsonValue::String(r.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(obj)
    }
}

/// Canonical enterprise user directory guaranteeing globally unique [`UserInitials`] and
/// fast resolution across principal slug, initials (`JXB` / `@jxb`), and full name
/// (`Jack Brewer` / `@Jack-Brewer`).
#[derive(Debug, Clone, Default)]
pub struct UserDirectory {
    by_slug: BTreeMap<String, UserProfileRecord>,
    slug_by_initials: BTreeMap<UserInitials, String>,
    slug_by_full_key: BTreeMap<String, String>,
}

fn normalize_name_lookup_key(raw: &str) -> String {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    trimmed
        .split(|c: char| c.is_whitespace() || c == '-' || c == '_')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

impl UserDirectory {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_slug.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_slug.is_empty()
    }

    /// Returns all currently taken initials across registered users.
    #[must_use]
    pub fn taken_initials(&self) -> BTreeSet<UserInitials> {
        self.slug_by_initials.keys().cloned().collect()
    }

    /// Returns all users ordered deterministically by full name.
    #[must_use]
    pub fn list(&self) -> Vec<&UserProfileRecord> {
        let mut users: Vec<&UserProfileRecord> = self.by_slug.values().collect();
        users.sort_by(|a, b| {
            a.full_name
                .full_name()
                .to_ascii_lowercase()
                .cmp(&b.full_name.full_name().to_ascii_lowercase())
        });
        users
    }

    /// Registers or updates a validated [`UserProfileRecord`], enforcing global uniqueness of
    /// [`UserInitials`] across distinct principals.
    pub fn register(&mut self, mut user: UserProfileRecord) -> Result<(), UserIdentityError> {
        let slug = user.principal_slug.trim().to_ascii_lowercase();
        if slug.is_empty() {
            return Err(UserIdentityError::EmptyPrincipalSlug);
        }
        user.principal_slug.clone_from(&slug);

        // Enforce initials match the user's full name for human users.
        if !user.is_agent {
            UserInitials::parse_for_name(user.initials.as_str(), &user.full_name)?;
        }

        // Enforce global uniqueness of initials across all users.
        if let Some(existing_slug) = self.slug_by_initials.get(&user.initials)
            && existing_slug != &slug
        {
            return Err(UserIdentityError::DuplicateInitials {
                initials: user.initials.as_str().to_owned(),
                existing_slug: existing_slug.clone(),
            });
        }

        // Clean up any previous index entries if re-registering the same slug.
        if let Some(prev) = self.by_slug.remove(&slug) {
            self.slug_by_initials.remove(&prev.initials);
            self.slug_by_full_key
                .remove(&normalize_name_lookup_key(&prev.full_name.full_name()));
        }

        self.slug_by_initials
            .insert(user.initials.clone(), slug.clone());
        self.slug_by_full_key.insert(
            normalize_name_lookup_key(&user.full_name.full_name()),
            slug.clone(),
        );
        self.by_slug.insert(slug, user);
        Ok(())
    }

    /// Registers a new user by automatically generating unique, profanity-safe 3–4 character
    /// initials from their [`FullName`].
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_auto_initials(
        &mut self,
        principal_slug: &str,
        full_name: FullName,
        is_agent: bool,
        title: impl Into<String>,
        department: impl Into<String>,
        email: impl Into<String>,
        roles: Vec<String>,
        prefer_len: Option<usize>,
    ) -> Result<UserProfileRecord, UserIdentityError> {
        let taken = self.taken_initials();
        let initials = UserInitials::generate_unique(&full_name, &taken, prefer_len)?;
        let record = UserProfileRecord {
            principal_slug: principal_slug.trim().to_ascii_lowercase(),
            full_name,
            initials,
            is_agent,
            title: title.into(),
            department: department.into(),
            email: email.into(),
            roles,
        };
        self.register(record.clone())?;
        Ok(record)
    }

    /// Loads users from a JSON string (`{ "users": [ ... ] }`), validating explicit initials or
    /// auto-generating unique valid initials when omitted.
    pub fn load_json_str(&mut self, raw_json: &str) -> Result<usize, UserIdentityError> {
        let root = JsonValue::parse(raw_json)
            .map_err(|e| UserIdentityError::InvalidJson(e.to_string()))?;
        let Some(users_arr) = root
            .as_object()
            .and_then(|o| o.get("users"))
            .and_then(JsonValue::as_array)
        else {
            return Err(UserIdentityError::InvalidJson(
                "expected top-level 'users' array".to_owned(),
            ));
        };

        let mut loaded = 0usize;
        for item in users_arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let slug = obj
                .get("principal_slug")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(UserIdentityError::EmptyPrincipalSlug)?;
            let is_agent = obj
                .get("is_agent")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let full_name = if let (Some(first), Some(last)) = (
                obj.get("first_name").and_then(JsonValue::as_str),
                obj.get("last_name").and_then(JsonValue::as_str),
            ) {
                FullName::from_parts(first, last)?
            } else if let Some(full) = obj.get("full_name").and_then(JsonValue::as_str) {
                FullName::parse(full)?
            } else {
                return Err(UserIdentityError::EmptyName);
            };

            let initials = if let Some(raw_init) = obj
                .get("initials")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if is_agent {
                    UserInitials::parse(raw_init)?
                } else {
                    UserInitials::parse_for_name(raw_init, &full_name)?
                }
            } else {
                let taken = self.taken_initials();
                UserInitials::generate_unique(&full_name, &taken, Some(3))?
            };

            let title = obj
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let department = obj
                .get("department")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let email = obj
                .get("email")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let roles = obj
                .get("roles")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            self.register(UserProfileRecord {
                principal_slug: slug.to_ascii_lowercase(),
                full_name,
                initials,
                is_agent,
                title,
                department,
                email,
                roles,
            })?;
            loaded += 1;
        }
        Ok(loaded)
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "users".to_owned(),
            JsonValue::Array(self.list().into_iter().map(UserProfileRecord::to_json_value).collect()),
        );
        JsonValue::Object(root).to_compact_string()
    }

    #[must_use]
    pub fn resolve_by_slug(&self, slug: &str) -> Option<&UserProfileRecord> {
        let norm = slug.trim().strip_prefix('@').unwrap_or(slug.trim()).to_ascii_lowercase();
        self.by_slug.get(&norm)
    }

    #[must_use]
    pub fn resolve_by_initials(&self, raw: &str) -> Option<&UserProfileRecord> {
        let parsed = UserInitials::parse(raw).ok()?;
        let slug = self.slug_by_initials.get(&parsed)?;
        self.by_slug.get(slug)
    }

    #[must_use]
    pub fn resolve_by_full_name(&self, raw: &str) -> Option<&UserProfileRecord> {
        let key = normalize_name_lookup_key(raw);
        let slug = self.slug_by_full_key.get(&key)?;
        self.by_slug.get(slug)
    }

    /// Resolves a user token given as slug (`"jack"`), initials (`"JXB"` / `"@jxb"`),
    /// hyphenated full name (`"@Jack-Brewer"` / `"Jack-Brewer"`), or spaced full name (`"Jack Brewer"`).
    #[must_use]
    pub fn resolve_any(&self, raw: &str) -> Option<&UserProfileRecord> {
        let cleaned = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
        if cleaned.is_empty() {
            return None;
        }
        self.resolve_by_slug(cleaned)
            .or_else(|| self.resolve_by_initials(cleaned))
            .or_else(|| self.resolve_by_full_name(cleaned))
    }

    /// Formats a user identifier into their full first and last name (`"Jack Brewer"`), falling
    /// back cleanly when not registered.
    #[must_use]
    pub fn format_full_name(&self, raw: &str) -> String {
        self.resolve_any(raw)
            .map_or_else(|| raw.trim().to_owned(), UserProfileRecord::display_full)
    }

    /// Formats a user identifier into their unique 3–4 character initials (`"JXB"`), falling back
    /// cleanly when not registered.
    #[must_use]
    pub fn format_initials(&self, raw: &str) -> String {
        self.resolve_any(raw).map_or_else(
            || raw.trim().to_owned(),
            |u| u.display_initials().to_owned(),
        )
    }

    /// Formats a user identifier into `"Full Name (INITIALS)"` (e.g. `"Jack Brewer (JXB)"`).
    #[must_use]
    pub fn format_full_with_initials(&self, raw: &str) -> String {
        self.resolve_any(raw).map_or_else(
            || raw.trim().to_owned(),
            UserProfileRecord::display_full_with_initials,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_name_requires_first_and_last_name() {
        let jack = FullName::parse("Jack Brewer").expect("valid full name");
        assert_eq!(jack.first_name(), "Jack");
        assert_eq!(jack.last_name(), "Brewer");
        assert_eq!(jack.full_name(), "Jack Brewer");
        assert_eq!(jack.mention_slug(), "Jack-Brewer");
        assert_eq!(jack.first_initial(), 'J');
        assert_eq!(jack.last_initial(), 'B');

        assert!(matches!(
            FullName::parse("Jack"),
            Err(UserIdentityError::MissingLastName(_))
        ));
        assert!(matches!(
            FullName::parse("   "),
            Err(UserIdentityError::EmptyName)
        ));
    }

    #[test]
    fn initials_validate_length_bounds_and_poor_taste_filter() {
        let jack = FullName::parse("Jack Brewer").expect("valid");
        assert_eq!(
            UserInitials::parse_for_name("JXB", &jack).expect("valid 3-char").as_str(),
            "JXB"
        );
        assert_eq!(
            UserInitials::parse_for_name("jaeb", &jack).expect("valid 4-char").as_str(),
            "JAEB"
        );
        assert_eq!(
            UserInitials::parse_for_name("JJEB", &jack).expect("valid 4-char").as_str(),
            "JJEB"
        );
        assert_eq!(
            UserInitials::parse_for_name("JXB", &jack).expect("valid").mention_token(),
            "@jxb"
        );

        assert!(matches!(
            UserInitials::parse("JB"),
            Err(UserIdentityError::InvalidInitialsLength(_))
        ));
        assert!(matches!(
            UserInitials::parse("JAAEB"),
            Err(UserIdentityError::InvalidInitialsLength(_))
        ));
        assert!(matches!(
            UserInitials::parse_for_name("JXR", &jack),
            Err(UserIdentityError::InitialsNameMismatch { .. })
        ));
        assert!(matches!(
            UserInitials::parse_for_name("AXB", &jack),
            Err(UserIdentityError::InitialsNameMismatch { .. })
        ));

        for bad in [
            "SEX", "sex", "DICK", "CUM", "ASS", "FUK", "SHIT", "CUNT", "PISS", "COCK", "SCUM",
            "ASEX", "FCUK", "TITS", "PORN", "SLUT", "NAZI",
        ] {
            assert!(
                is_initials_in_poor_taste(bad),
                "expected '{bad}' to be rejected as poor taste"
            );
            assert!(
                matches!(
                    UserInitials::parse(bad),
                    Err(UserIdentityError::InitialsInPoorTaste(_))
                ),
                "UserInitials::parse must reject '{bad}'"
            );
        }
    }

    #[test]
    fn generator_creates_unique_valid_profanity_free_initials_at_scale() {
        let jack = FullName::parse("Jack Brewer").expect("valid");
        let mut taken = BTreeSet::new();
        for idx in 0..60u64 {
            let prefer = if idx % 2 == 0 { Some(3) } else { Some(4) };
            let init = UserInitials::generate_unique_with_seed(&jack, &taken, prefer, idx * 7919)
                .expect("unique initials");
            assert!(init.as_str().starts_with('J'));
            assert!(init.as_str().ends_with('B'));
            assert!(!is_initials_in_poor_taste(init.as_str()));
            assert!(taken.insert(init), "must be strictly unique");
        }
        assert_eq!(taken.len(), 60);

        // Edge case: name whose (first, last) letters can spell blocked words (e.g. Sam Xu -> SEX,
        // Chris Miller -> CUM, Dan King -> DICK). Generator must never emit blocked combinations.
        for (first, last) in [("Sam", "Xu"), ("Chris", "Miller"), ("Dan", "King")] {
            let nm = FullName::from_parts(first, last).expect("valid");
            let mut local_taken = BTreeSet::new();
            for s in 0..40u64 {
                let init = UserInitials::generate_unique_with_seed(&nm, &local_taken, None, s)
                    .expect("safe initials");
                assert!(!is_initials_in_poor_taste(init.as_str()));
                assert!(local_taken.insert(init));
            }
        }
    }

    #[test]
    fn user_directory_enforces_unique_initials_and_resolves_mentions() {
        let mut dir = UserDirectory::new();
        let raw = r#"{
          "users": [
            {
              "principal_slug": "jack",
              "first_name": "Jack",
              "last_name": "Brewer",
              "initials": "JXB",
              "title": "Quantitative Analyst",
              "department": "Investment Group",
              "email": "jack.brewer@caspian.local",
              "roles": ["data_consumer"]
            },
            {
              "principal_slug": "alice",
              "first_name": "Alice",
              "last_name": "Chen",
              "initials": "AKC",
              "title": "Managing Director, IG Data",
              "department": "Investment Group",
              "email": "alice.chen@caspian.local",
              "roles": ["data_owner"]
            }
          ]
        }"#;
        assert_eq!(dir.load_json_str(raw).expect("load users"), 2);

        // Resolves by slug, initials, @initials, full name, and @First-Last
        for query in ["jack", "@jack", "JXB", "jxb", "@jxb", "Jack Brewer", "@Jack-Brewer", "jack-brewer"] {
            let u = dir.resolve_any(query).unwrap_or_else(|| panic!("must resolve '{query}'"));
            assert_eq!(u.principal_slug, "jack");
            assert_eq!(u.display_full(), "Jack Brewer");
            assert_eq!(u.display_initials(), "JXB");
            assert_eq!(u.display_full_with_initials(), "Jack Brewer (JXB)");
            assert_eq!(u.mention_by_initials(), "@jxb");
            assert_eq!(u.mention_by_full_name(), "@Jack-Brewer");
        }

        // Duplicate initials across different principals must be rejected.
        let dup = UserProfileRecord {
            principal_slug: "james_b".to_owned(),
            full_name: FullName::parse("James Baker").expect("valid"),
            initials: UserInitials::parse("JXB").expect("valid"),
            is_agent: false,
            title: String::new(),
            department: String::new(),
            email: String::new(),
            roles: Vec::new(),
        };
        assert!(matches!(
            dir.register(dup),
            Err(UserIdentityError::DuplicateInitials { .. })
        ));
    }
}
