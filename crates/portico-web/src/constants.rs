//! Named domain-neutral timeouts, TTLs, limits, capacities, and layout constants for `portico-web`.

use std::time::Duration;

pub use portico_core::constants::{SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MINUTE};

// --- SSE, HTTP & Background Worker Timeouts ---

/// SSE keep-alive heartbeat interval across `/sse/portal`, `/api/copilot/chat/stream`, and proxied SSE.
pub const SSE_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// HTTP timeout for fetching remote OIDC JWKS documents.
pub const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(3);
/// Default remote JWKS cache TTL in seconds (`5` minutes).
pub const DEFAULT_JWKS_TTL_SECS: u64 = 5 * SECS_PER_MINUTE;
/// Minimum allowed remote JWKS cache TTL in seconds.
pub const MIN_JWKS_TTL_SECS: u64 = 5;
/// Timeout for extension-supplied live `/ops` telemetry snapshots.
pub const OPS_TELEMETRY_TIMEOUT: Duration = Duration::from_millis(800);
/// Timeout for server-side render-slot HTML fragment pre-rendering.
pub const RENDER_SLOT_SSR_TIMEOUT: Duration = Duration::from_millis(800);
/// Timeout for reverse-proxied upstream slice requests.
pub const UPSTREAM_PROXY_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for outbound AI Copilot LLM requests before falling back to deterministic planning.
pub const COPILOT_LLM_TIMEOUT: Duration = Duration::from_secs(2);
/// Background outbox relay polling interval.
pub const OUTBOX_RELAY_POLL_INTERVAL: Duration = Duration::from_secs(2);

// --- Auth, Session, Impersonation & Cache TTLs ---

/// Default portal session & JWT lifetime (`1` hour).
pub const DEFAULT_SESSION_TTL_SECS: u64 = SECS_PER_HOUR;
/// Minimum allowed session / step-up lifetime (`1` minute).
pub const MIN_SESSION_TTL_SECS: u64 = SECS_PER_MINUTE;
/// Minimum allowed minted Bearer token lifetime (`30` seconds).
pub const MIN_BEARER_TOKEN_TTL_SECS: u64 = 30;
/// Maximum allowed session / JWT lifetime (`24` hours).
pub const MAX_SESSION_TTL_SECS: u64 = SECS_PER_DAY;
/// Default read-only admin impersonation session lifetime (`15` minutes).
pub const DEFAULT_IMPERSONATION_TTL_SECS: u64 = 15 * SECS_PER_MINUTE;
/// Maximum read-only admin impersonation session lifetime (`1` hour).
pub const MAX_IMPERSONATION_TTL_SECS: u64 = SECS_PER_HOUR;
/// Step-up MFA elevation grant lifetime (`2` minutes).
pub const STEP_UP_TTL_SECS: u64 = 2 * SECS_PER_MINUTE;
/// Live screen-presence heartbeat TTL before a viewer is evicted (`20` seconds).
pub const PRESENCE_TTL_SECS: u64 = 20;
/// Browser cache TTL for `/favicon.ico` (`24` hours).
pub const FAVICON_CACHE_MAX_AGE_SECS: u64 = SECS_PER_DAY;
/// Minimum RFC 7636 PKCE S256 challenge length in characters.
pub const MIN_PKCE_CHALLENGE_LEN: usize = 32;
/// Prefix length exposed in redacted sample JWT previews.
pub const SAMPLE_TOKEN_PREFIX_LEN: usize = 36;

// --- Channels, Rate Limits & Canary Defaults ---

/// Broadcast channel buffer capacity for `/sse/portal` live events.
pub const SSE_BROADCAST_CAPACITY: usize = 64;
/// Global per-principal HTTP rate-limiter burst capacity.
pub const PORTAL_RATE_LIMIT_BURST: u32 = 600;
/// Global per-principal HTTP rate-limiter sustained refill rate (requests/sec).
pub const PORTAL_RATE_LIMIT_RPS: f64 = 10.0;
/// Dedicated probe endpoint rate-limiter burst capacity.
pub const PROBE_RATE_LIMIT_BURST: u32 = 5;
/// Dedicated probe endpoint rate-limiter sustained refill rate (requests/sec).
pub const PROBE_RATE_LIMIT_RPS: f64 = 0.2;
/// Default widget canary traffic percentage when promoted without an explicit percentage.
pub const DEFAULT_CANARY_PERCENT: u8 = 20;
/// Minimum active canary ring traffic percentage.
pub const MIN_CANARY_PERCENT: u8 = 1;
/// Maximum active canary ring traffic percentage.
pub const MAX_CANARY_PERCENT: u8 = 100;
/// Default RUM error count before automatic canary rollback.
pub const DEFAULT_AUTO_ROLLBACK_THRESHOLD: u64 = 3;
/// Minimum configurable canary auto-rollback error threshold.
pub const MIN_AUTO_ROLLBACK_THRESHOLD: u64 = 1;
/// Maximum configurable canary auto-rollback error threshold.
pub const MAX_AUTO_ROLLBACK_THRESHOLD: u64 = 50;

// --- Workspace Layout & Grid Bounds ---

/// Minimum widget column span in the 12-column portal layout grid.
pub const GRID_MIN_COLS: u8 = 4;
/// Maximum widget column span in the 12-column portal layout grid.
pub const GRID_MAX_COLS: u8 = 12;
/// Maximum tiles permitted in a single saved workspace layout.
pub const MAX_WORKSPACE_TILES: usize = 24;
/// Maximum named workspace views per principal.
pub const MAX_NAMED_WORKSPACE_VIEWS: usize = 12;
/// Maximum character length for a saved workspace view name.
pub const MAX_VIEW_NAME_LEN: usize = 40;
/// Reserved identifier for the non-editable role-default tab on `/home`.
pub const HOME_DEFAULT_TAB_ID: &str = "overview";
/// Default personal editable Workspace tab identifier on `/home` where pinned and
/// customized portlets land.
pub const HOME_WORKSPACE_TAB_ID: &str = "workspace";
/// Default display title for the personal Workspace tab on `/home`.
pub const HOME_WORKSPACE_TAB_TITLE: &str = "Workspace";
/// Maximum user-configured custom tabs per principal on `/home`.
pub const MAX_HOME_CUSTOM_TABS: usize = 10;
/// Maximum character length for a custom Home tab display title.
pub const MAX_HOME_TAB_TITLE_LEN: usize = 40;

// --- Telemetry, Preferences, Notifications & Display Caps ---

/// Maximum recent slot-health records retained in memory.
pub const SLOT_HEALTH_RECENT_CAP: usize = 60;
/// Maximum recent slot-health transitions included in JSON snapshots.
pub const SLOT_HEALTH_SNAPSHOT_LIMIT: usize = 15;
/// Maximum RUM events accepted per single client beacon batch.
pub const RUM_BATCH_MAX_EVENTS: usize = 100;
/// Upper bound on clamped client-reported RUM durations in milliseconds (`2` minutes).
pub const RUM_MAX_DURATION_MS: f64 = 120_000.0;
/// Maximum mount-duration samples retained per widget for percentile estimation.
pub const RUM_MOUNT_SAMPLES_CAP: usize = 200;
/// Maximum recent RUM events retained in memory.
pub const RUM_RECENT_CAP: usize = 100;
/// Maximum recent RUM events included in JSON snapshots.
pub const RUM_SNAPSHOT_LIMIT: usize = 20;
/// Maximum pinned items stored in user preferences.
pub const MAX_PREFS_PINNED: usize = 16;
/// Maximum recent items stored in user preferences.
pub const MAX_PREFS_RECENTS: usize = 12;
/// Maximum items aggregated per category in unified notifications.
pub const MAX_NOTIF_CATEGORY_ITEMS: usize = 12;
/// Maximum recent OTLP spans rendered in the `/ops` trace table.
pub const MAX_OTLP_SPANS_DISPLAY: usize = 25;
/// Default hit limit for portal-wide hybrid search queries.
pub const DEFAULT_PORTAL_SEARCH_LIMIT: usize = 25;
/// Maximum characters shown for abbreviated W3C trace IDs in UI tables.
pub const TRACE_ID_SHORT_LEN: usize = 10;
/// Maximum characters shown for recent workflow items in snapshots.
pub const MAX_RECENT_WORKFLOW_ITEMS: usize = 20;

// --- Input Sanitization / Field Truncation Caps ---

/// Maximum character length for short identifiers (`tile_id`, `screen`, `code`, `item.id`, `item.label`).
pub const MAX_SHORT_ID_LEN: usize = 64;
/// Maximum character length for tenant/runtime slug identifiers.
pub const MAX_RUNTIME_SLUG_LEN: usize = 32;
/// Maximum character length for version / session identifiers.
pub const MAX_VERSION_OR_SESSION_LEN: usize = 48;
/// Maximum character length for preference item `kind` tags.
pub const MAX_PREF_KIND_LEN: usize = 24;
/// Maximum character length for scrubbed URL paths / `href` fields.
pub const MAX_SCRUBBED_URL_LEN: usize = 180;
/// Maximum character length for short scrubbed path segments.
pub const MAX_SHORT_PATH_LEN: usize = 160;
/// Maximum character length for slot-health messages.
pub const MAX_TELEMETRY_MESSAGE_LEN: usize = 200;
/// Maximum character length for step-up reason descriptions.
pub const MAX_STEP_UP_REASON_LEN: usize = 120;
/// Maximum character length for step-up action identifiers.
pub const MAX_STEP_UP_ACTION_LEN: usize = 40;
