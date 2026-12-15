//! Zero-dependency production wire-protocol backing-store adapters for `portico-kernel`:
//!
//! - `postgres::PostgresPgBackend` (`PgBackend`): native `PostgreSQL` 16 wire protocol v3.0
//!   with `SCRAM-SHA-256` authentication, `SET LOCAL search_path`, Extended Query parameter
//!   binding, and atomic `portico_kernel.portico_outbox` commits (`DATABASE_URL`).
//! - `valkey::RespValkeyBackend` (`ValkeyBackend`): native Valkey 8 RESP2 protocol with ACL
//!   `AUTH`, `GET`/`SET`/`DEL`, and atomic `SET ... EX ... NX` (`VALKEY_URL`).
//! - `qdrant::QdrantSearchBackend` (`SearchBackend`): Qdrant HTTP/1.1 REST collection
//!   provisioning, dense vector + ACL payload upserts, and deletions (`QDRANT_URL`).
//! - `redpanda::RedpandaKafkaBroker` (`KafkaBroker`): Redpanda Pandaproxy HTTP REST v3
//!   `CloudEvents` OBO publisher with broker offset capture (`REDPANDA_HTTP_URL`).
//!
//! Use [`BackendBundle::from_env`] to automatically wire real adapters whenever their
//! corresponding environment variables are set, while preserving zero-config in-memory
//! defaults when unset.

pub(crate) mod crypto;
pub(crate) mod ed25519;
pub(crate) mod http_client;

pub mod postgres;
pub mod qdrant;
pub mod redpanda;
pub mod valkey;

use std::env;
use std::sync::Arc;

use crate::kafka::{InMemoryKafkaBroker, KafkaBroker};
use crate::search::{InMemorySearchBackend, SearchBackend};
use crate::storage::{
    InMemoryPgBackend, InMemoryValkeyBackend, PgAuditSink, PgBackend, ValkeyBackend,
};
use crate::workflow::{InMemoryWorkflowStore, PostgresWorkflowStore, WorkflowStore};

pub use postgres::{PgConfig, PostgresPgBackend};
pub use qdrant::{QdrantConfig, QdrantSearchBackend};
pub use redpanda::{RedpandaConfig, RedpandaKafkaBroker};
pub use valkey::{ValkeyConfig, RespValkeyBackend};

/// Status snapshot for one backing-store adapter (safe to expose in `/api/kernel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterStatus {
    /// Logical adapter role (`postgres`, `valkey`, `qdrant`, `redpanda`).
    pub store: &'static str,
    /// Active driver mode (`in-memory`, `postgres-v3`, `valkey-resp`, `qdrant-http`, `redpanda-http`).
    pub driver: &'static str,
    /// Credential-redacted endpoint URL, or `"in-memory"`.
    pub endpoint: String,
    /// Whether the startup health probe succeeded (`true` for in-memory).
    pub healthy: bool,
    /// Optional diagnostic detail if an adapter fell back or failed a probe.
    pub detail: String,
}

/// Aggregated status report for all 4 backing-store adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendReport {
    /// `PostgreSQL` adapter status.
    pub postgres: AdapterStatus,
    /// Valkey adapter status.
    pub valkey: AdapterStatus,
    /// Qdrant search adapter status.
    pub qdrant: AdapterStatus,
    /// Redpanda / Kafka adapter status.
    pub redpanda: AdapterStatus,
}

impl BackendReport {
    /// Returns all 4 adapter statuses as an ordered array.
    pub fn as_array(&self) -> [&AdapterStatus; 4] {
        [&self.postgres, &self.valkey, &self.qdrant, &self.redpanda]
    }
}

/// Complete set of resolved backing-store trait objects ready for `PlatformKernel::new`.
pub struct BackendBundle {
    /// Active `PostgreSQL` backend (real `PostgresPgBackend` or `InMemoryPgBackend`).
    pub pg: Arc<dyn PgBackend>,
    /// Active Valkey backend (real `RespValkeyBackend` or `InMemoryValkeyBackend`).
    pub valkey: Arc<dyn ValkeyBackend>,
    /// Active Kafka broker (real `RedpandaKafkaBroker` or `InMemoryKafkaBroker`).
    pub kafka: Arc<dyn KafkaBroker>,
    /// Active search backend (real `QdrantSearchBackend` or `InMemorySearchBackend`).
    pub search: Arc<dyn SearchBackend>,
    /// Active workflow engine store (real `PostgresWorkflowStore` or `InMemoryWorkflowStore`).
    pub workflow: Arc<dyn WorkflowStore>,
    /// Optional concrete in-memory PG reference for zero-config diagnostics.
    pub in_memory_pg: Option<Arc<InMemoryPgBackend>>,
    /// Redacted telemetry report for `/api/kernel` and startup banners.
    pub report: BackendReport,
}

impl BackendBundle {
    /// Builds an `AuditLedger` wired with a `PgAuditSink` targeting `self.pg`
    /// so every immutable audit record dual-writes into `portico_kernel.audit_ledger`.
    pub fn audit_ledger(&self) -> portico_core::AuditLedger {
        portico_core::AuditLedger::with_sink(Arc::new(PgAuditSink::new(Arc::clone(&self.pg))))
    }

    /// Constructs an all-in-memory `BackendBundle` (deterministic tests / zero-config default).
    pub fn in_memory() -> Self {
        let mem_pg = Arc::new(InMemoryPgBackend::new());
        Self {
            pg: Arc::clone(&mem_pg) as Arc<dyn PgBackend>,
            valkey: Arc::new(InMemoryValkeyBackend::new()),
            kafka: Arc::new(InMemoryKafkaBroker::new()),
            search: Arc::new(InMemorySearchBackend::new()),
            workflow: Arc::new(InMemoryWorkflowStore::new()),
            in_memory_pg: Some(mem_pg),
            report: BackendReport {
                postgres: AdapterStatus {
                    store: "postgres",
                    driver: "in-memory",
                    endpoint: "in-memory".to_owned(),
                    healthy: true,
                    detail: "zero-config InMemoryPgBackend".to_owned(),
                },
                valkey: AdapterStatus {
                    store: "valkey",
                    driver: "in-memory",
                    endpoint: "in-memory".to_owned(),
                    healthy: true,
                    detail: "zero-config InMemoryValkeyBackend".to_owned(),
                },
                qdrant: AdapterStatus {
                    store: "qdrant",
                    driver: "in-memory",
                    endpoint: "in-memory".to_owned(),
                    healthy: true,
                    detail: "zero-config InMemorySearchBackend".to_owned(),
                },
                redpanda: AdapterStatus {
                    store: "redpanda",
                    driver: "in-memory",
                    endpoint: "in-memory".to_owned(),
                    healthy: true,
                    detail: "zero-config InMemoryKafkaBroker".to_owned(),
                },
            },
        }
    }

    /// Resolves backing-store adapters from process environment variables:
    /// - `DATABASE_URL` → [`PostgresPgBackend`]
    /// - `VALKEY_URL` → [`RespValkeyBackend`]
    /// - `QDRANT_URL` (+ optional `QDRANT_COLLECTION`, `QDRANT_API_KEY`) → [`QdrantSearchBackend`]
    /// - `REDPANDA_HTTP_URL` (or `KAFKA_REST_URL`) → [`RedpandaKafkaBroker`]
    ///
    /// Any unset variable defaults to its zero-config `InMemory*` backend.
    /// If a configured endpoint is unreachable at startup and `PORTICO_STRICT_BACKENDS=1` is NOT set,
    /// the bundle gracefully falls back to `InMemory*` and records the probe failure in `report`.
    pub fn from_env() -> Result<Self, String> {
        let strict = env::var("PORTICO_STRICT_BACKENDS")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));

        Self::from_env_map(
            env::var("DATABASE_URL")
                .or_else(|_| env::var("PORTICO_PG_KERNEL_URL"))
                .ok()
                .as_deref(),
            env::var("VALKEY_URL")
                .or_else(|_| env::var("PORTICO_VALKEY_KERNEL_URL"))
                .ok()
                .as_deref(),
            env::var("QDRANT_URL")
                .or_else(|_| env::var("PORTICO_QDRANT_URL"))
                .ok()
                .as_deref(),
            env::var("QDRANT_COLLECTION")
                .or_else(|_| env::var("PORTICO_QDRANT_COLLECTION"))
                .ok()
                .as_deref(),
            env::var("QDRANT_API_KEY").ok().as_deref(),
            env::var("REDPANDA_HTTP_URL")
                .or_else(|_| env::var("PORTICO_REDPANDA_HTTP_URL"))
                .or_else(|_| env::var("KAFKA_REST_URL"))
                .ok()
                .as_deref(),
            strict,
        )
    }

    /// Pure configurable builder used by [`Self::from_env`] and deterministic unit tests.
    pub fn from_env_map(
        database_url: Option<&str>,
        valkey_url: Option<&str>,
        qdrant_url: Option<&str>,
        qdrant_collection: Option<&str>,
        qdrant_api_key: Option<&str>,
        redpanda_url: Option<&str>,
        strict: bool,
    ) -> Result<Self, String> {
        let mut bundle = Self::in_memory();

        // 1. PostgreSQL
        if let Some(raw) = database_url.map(str::trim).filter(|s| !s.is_empty()) {
            let cfg = PgConfig::parse_url(raw)?;
            let redacted = cfg.redacted_url();
            let adapter = Arc::new(PostgresPgBackend::new(cfg.clone()));
            match adapter.ping() {
                Ok(()) => {
                    let wf_store = Arc::new(PostgresWorkflowStore::new(cfg));
                    let pg_detail = match wf_store.ensure_schema() {
                        Ok(()) => {
                            bundle.workflow = wf_store;
                            "connected via PGv3 SCRAM-SHA-256 (workflow schema ready)".to_owned()
                        }
                        Err(err) if strict => {
                            return Err(format!(
                                "DATABASE_URL ({redacted}) workflow schema init failed: {err}"
                            ));
                        }
                        Err(err) => {
                            format!(
                                "connected via PGv3 SCRAM-SHA-256 (workflow fallback to in-memory: {err})"
                            )
                        }
                    };
                    bundle.pg = adapter;
                    bundle.in_memory_pg = None;
                    bundle.report.postgres = AdapterStatus {
                        store: "postgres",
                        driver: "postgres-v3",
                        endpoint: redacted,
                        healthy: true,
                        detail: pg_detail,
                    };
                }
                Err(err) if strict => {
                    return Err(format!("DATABASE_URL ({redacted}) unreachable: {err}"));
                }
                Err(err) => {
                    bundle.report.postgres = AdapterStatus {
                        store: "postgres",
                        driver: "in-memory",
                        endpoint: redacted,
                        healthy: false,
                        detail: format!("fallback to in-memory ({err})"),
                    };
                }
            }
        }

        // 2. Valkey
        if let Some(raw) = valkey_url.map(str::trim).filter(|s| !s.is_empty()) {
            let cfg = ValkeyConfig::parse_url(raw)?;
            let redacted = cfg.redacted_url();
            let adapter = Arc::new(RespValkeyBackend::new(cfg));
            match adapter.ping() {
                Ok(()) => {
                    bundle.valkey = adapter;
                    bundle.report.valkey = AdapterStatus {
                        store: "valkey",
                        driver: "valkey-resp",
                        endpoint: redacted,
                        healthy: true,
                        detail: "connected via RESP2 ACL AUTH".to_owned(),
                    };
                }
                Err(err) if strict => {
                    return Err(format!("VALKEY_URL ({redacted}) unreachable: {err}"));
                }
                Err(err) => {
                    bundle.report.valkey = AdapterStatus {
                        store: "valkey",
                        driver: "in-memory",
                        endpoint: redacted,
                        healthy: false,
                        detail: format!("fallback to in-memory ({err})"),
                    };
                }
            }
        }

        // 3. Qdrant
        if let Some(raw) = qdrant_url.map(str::trim).filter(|s| !s.is_empty()) {
            let mut cfg = QdrantConfig::parse_url(raw)?;
            if let Some(col) = qdrant_collection.map(str::trim).filter(|s| !s.is_empty()) {
                cfg = cfg.with_collection(col);
            }
            if let Some(key) = qdrant_api_key.map(str::trim).filter(|s| !s.is_empty()) {
                cfg = cfg.with_api_key(key);
            }
            let redacted = cfg.redacted_url();
            let adapter = Arc::new(QdrantSearchBackend::new(cfg));
            match adapter.ping().and_then(|()| adapter.ensure_collection()) {
                Ok(()) => {
                    let hydrated = adapter.hydrate_from_remote().unwrap_or(0);
                    bundle.search = adapter;
                    bundle.report.qdrant = AdapterStatus {
                        store: "qdrant",
                        driver: "qdrant-http",
                        endpoint: redacted,
                        healthy: true,
                        detail: format!("connected & provisioned ({hydrated} hydrated)"),
                    };
                }
                Err(err) if strict => {
                    return Err(format!("QDRANT_URL ({redacted}) unreachable: {err}"));
                }
                Err(err) => {
                    bundle.report.qdrant = AdapterStatus {
                        store: "qdrant",
                        driver: "in-memory",
                        endpoint: redacted,
                        healthy: false,
                        detail: format!("fallback to in-memory ({err})"),
                    };
                }
            }
        }

        // 4. Redpanda / Kafka
        if let Some(raw) = redpanda_url.map(str::trim).filter(|s| !s.is_empty()) {
            let cfg = RedpandaConfig::parse_url(raw)?;
            let redacted = cfg.redacted_url();
            let adapter = Arc::new(RedpandaKafkaBroker::new(cfg));
            match adapter.ping() {
                Ok(()) => {
                    bundle.kafka = adapter;
                    bundle.report.redpanda = AdapterStatus {
                        store: "redpanda",
                        driver: "redpanda-http",
                        endpoint: redacted,
                        healthy: true,
                        detail: "connected via Pandaproxy REST v3".to_owned(),
                    };
                }
                Err(err) if strict => {
                    return Err(format!("REDPANDA_HTTP_URL ({redacted}) unreachable: {err}"));
                }
                Err(err) => {
                    bundle.report.redpanda = AdapterStatus {
                        store: "redpanda",
                        driver: "in-memory",
                        endpoint: redacted,
                        healthy: false,
                        detail: format!("fallback to in-memory ({err})"),
                    };
                }
            }
        }

        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_bundle_defaults_to_in_memory_and_respects_strict_flag() {
        let bundle = BackendBundle::from_env_map(None, None, None, None, None, None, false)
            .expect("empty env succeeds with in-memory defaults");
        assert_eq!(bundle.report.postgres.driver, "in-memory");
        assert_eq!(bundle.report.valkey.driver, "in-memory");
        assert_eq!(bundle.report.qdrant.driver, "in-memory");
        assert_eq!(bundle.report.redpanda.driver, "in-memory");
        assert!(bundle.in_memory_pg.is_some());

        // Non-strict unreachable URL gracefully falls back and records redacted endpoint
        let fallback = BackendBundle::from_env_map(
            None,
            Some("valkey://portico_kernel:topsecret@127.0.0.1:1"),
            None,
            None,
            None,
            None,
            false,
        )
        .expect("non-strict falls back cleanly");
        assert_eq!(fallback.report.valkey.driver, "in-memory");
        assert!(!fallback.report.valkey.healthy);
        assert!(!fallback.report.valkey.endpoint.contains("topsecret"));

        // Strict unreachable URL fails fast with redacted error
        let strict_err = BackendBundle::from_env_map(
            None,
            Some("valkey://portico_kernel:topsecret@127.0.0.1:1"),
            None,
            None,
            None,
            None,
            true,
        )
        .err()
        .expect("strict mode must fail on unreachable backend");
        assert!(!strict_err.contains("topsecret"));
    }
}
