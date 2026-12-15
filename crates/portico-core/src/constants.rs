//! Shared domain-neutral time, identifier, and cryptographic constants for `portico-core`.

/// Seconds in one minute.
pub const SECS_PER_MINUTE: u64 = 60;
/// Seconds in one hour.
pub const SECS_PER_HOUR: u64 = 60 * SECS_PER_MINUTE;
/// Seconds in one calendar day (24 hours).
pub const SECS_PER_DAY: u64 = 24 * SECS_PER_HOUR;

/// Milliseconds per second.
pub const MILLIS_PER_SEC: f64 = 1_000.0;
/// Exact `f64` seconds in one minute (lossless conversion).
pub const SECS_PER_MINUTE_F64: f64 = 60.0;
/// Exact `f64` seconds in one hour (lossless conversion).
pub const SECS_PER_HOUR_F64: f64 = 3_600.0;
/// Exact `f64` seconds in one calendar day (lossless conversion).
pub const SECS_PER_DAY_F64: f64 = 86_400.0;

/// Maximum byte length for short slug/role identifiers (`RoleName`, `PersonaId`, `WorkflowId`, etc.).
pub const MAX_SLUG_ID_BYTES: usize = 64;
/// Maximum byte length for qualified identifiers (`ActionName`, `DatasetId`, `ColumnName`, `BusTopic`, opaque IDs).
pub const MAX_QUALIFIED_ID_BYTES: usize = 128;
/// Maximum byte length for 3-segment semantic metric identifiers (`<domain>.<perspective>.<name>`).
pub const MAX_SEMANTIC_METRIC_ID_BYTES: usize = 192;
/// Maximum byte length for Kafka / Redpanda topic names per Apache Kafka specification.
pub const MAX_KAFKA_TOPIC_BYTES: usize = 249;
/// Maximum byte length for URN / model / contract / state-path identifiers.
pub const MAX_URN_ID_BYTES: usize = 256;

/// SHA-256 block size in bytes (512 bits).
pub const SHA256_BLOCK_BYTES: usize = 64;
/// SHA-256 digest size in bytes (256 bits).
pub const SHA256_DIGEST_BYTES: usize = 32;
/// Number of initial 32-bit message words parsed directly from each 512-bit SHA-256 block.
pub const SHA256_INITIAL_WORDS: usize = 16;
/// SHA-256 padding alignment remainder (`len % 64 == 56`, leaving 8 bytes for bit length).
pub const SHA256_PAD_TARGET_MOD: usize = 56;
/// Maximum padding overhead for SHA-256 (`1` marker byte + up to `63` zero bytes + `8` length bytes).
pub const SHA256_MAX_PADDING_BYTES: usize = 72;
/// HMAC inner pad byte per RFC 2104.
pub const HMAC_IPAD_BYTE: u8 = 0x36;
/// HMAC outer pad byte per RFC 2104.
pub const HMAC_OPAD_BYTE: u8 = 0x5c;

/// Minimum `HyperLogLog++` precision bits (`2^4 = 16` registers).
pub const MIN_HLL_PRECISION: u8 = 4;
/// Default `HyperLogLog++` precision bits (`2^12 = 4096` registers, ~0.8% RSE).
pub const DEFAULT_HLL_PRECISION: u8 = 12;
/// Maximum `HyperLogLog++` precision bits (`2^18 = 262,144` registers).
pub const MAX_HLL_PRECISION: u8 = 18;
/// Default maximum staleness window (seconds) when `ServeStaleWhileRevalidating` is opted into.
pub const DEFAULT_STALE_MAX_SECONDS: u64 = 300;
/// Default wait timeout (milliseconds) when `WaitForRefresh` stale policy is configured.
pub const DEFAULT_WAIT_FOR_REFRESH_MS: u64 = 5_000;
/// Minimum k-anonymity cohort group size for `ClsMetricPolicy::AggregateSafe`.
pub const MIN_K_ANONYMITY_GROUP_SIZE: u32 = 2;
/// Reserved physical Parquet column materialized in rollups for post-rollup k-anonymity checks.
pub const ROLLUP_ROW_COUNT_COLUMN: &str = "__portico_row_count";
