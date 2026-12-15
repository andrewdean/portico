//! `portico-kernel`: Zero-dependency Runtime Kernel primitives for the
//! Portico Web & Vertical-Slice Micro-Frontend Portal Framework.

mod json_util;

pub mod adapters;
pub mod kafka;
pub mod mcp;
pub mod ops;
pub mod relay;
pub mod search;
pub mod slice;
pub mod storage;
pub mod transport;
pub mod trust;
pub mod workflow;

pub use adapters::{
    AdapterStatus, BackendBundle, BackendReport, PgConfig, PostgresPgBackend, QdrantConfig,
    QdrantSearchBackend, RedpandaConfig, RedpandaKafkaBroker, RespValkeyBackend, ValkeyConfig,
};
pub use kafka::{
    CloudEventHeaders, ConsumeAuthContext, ConsumeOutcome, InMemoryKafkaBroker, KafkaBroker,
    KafkaError, KafkaMessage, ScopedKafka,
};
pub use mcp::{McpCallRequest, McpCallResult, McpGateway, McpToolKind, McpToolSpec};
pub use ops::{DEFAULT_MAX_OTLP_SPANS, OtlpSpan, OtlpTracer, RateLimitDecision, RateLimiter};
pub use relay::{OutboxRelay, RelayBatchReport, RelayMetrics};
pub use search::{
    DEFAULT_RRF_K, DisambiguationPrompt, DisambiguationSenseCount, FacetBucket, FacetedSearchHit,
    FacetedSearchQuery, FacetedSearchResult, HybridSearchEngine, InMemorySearchBackend,
    QDRANT_COLLECTION_NAME, SearchBackend, SearchDocMetadata, SearchDocument, SearchHit,
    SearchQuery, SearchResult,
};
pub use slice::{
    CapabilitySlice, ManifestPageRoute, PlatformKernel, PortalNavigation, SliceContext, SliceError,
};
pub use storage::{
    ExecutedStatement, IdempotencyStatus, InMemoryPgBackend, InMemoryValkeyBackend, OutboxRecord,
    OutboxTarget, PendingOutboxEntry, PgAuditSink, PgBackend, ScopedPg, ScopedValkey, SqlParam,
    StorageError, TxReceipt, ValkeyBackend,
};
pub use transport::{HttpMethod, OutboundHeaders, ProxyDispatch, ProxyRoutePlan, TransportError};
pub use trust::{
    BffHeaderSigner, BffSignedContext, DEFAULT_ED25519_KID, DEFAULT_JWT_KID, DEFAULT_MAX_SKEW_SECS,
    HEADER_BFF_SIGNATURE, HEADER_BFF_TENANT, HEADER_BFF_TIMESTAMP, HEADER_TRACE_ID,
    HEADER_TRACEPARENT, JwtClaims, JwtVerifier, RemoteJwksCache, SIGNATURE_VERSION_PREFIX,
    TraceContext, TrustError, compute_pkce_s256, verify_pkce_s256,
};
pub use workflow::{
    FiredTimerReport, InMemoryWorkflowStore, PostgresWorkflowStore, WorkflowEventRecord,
    WorkflowInstanceView, WorkflowNodeSummary, WorkflowStore, WorkflowStoreError,
    WorkflowTaskView,
};
