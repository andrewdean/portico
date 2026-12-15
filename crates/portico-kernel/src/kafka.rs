//! Slice-scoped Kafka messaging capability (`ScopedKafka`) with topic-ownership
//! enforcement, `CloudEvents` OBO provenance propagation, `event_id` deduplication,
//! async Cedar + `RevocationStore` re-evaluation (preventing confused-deputy
//! escalation), and automatic Dead-Letter Queue (`portico.dlq.<slice>`) routing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock};

use portico_core::{
    ActionName, AgentId, AuditDecision, AuditLedger, AuthPipeline, AuthorizedGrant, CapError,
    CedarEvaluator, ColumnName, DatasetId, DelegationId, Principal, RevocationStore, RoleName,
    SliceId, TopicName, UserId,
};

use crate::json_util::write_escaped_str;

// ---------------------------------------------------------------------------
// CloudEvents Provenance & Kafka Message ADTs
// ---------------------------------------------------------------------------

/// `CloudEvents` provenance & tracing headers carried on every `Portico` Kafka message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudEventHeaders {
    /// Unique event identifier used for consumer idempotency deduplication.
    pub event_id: String,
    /// Immediate actor ID (human user or AI/service agent).
    pub actor_id: String,
    /// Delegating human subject ID (present for `Human` and `AgentOnBehalfOf`).
    pub subject_id: Option<String>,
    /// Revocable OBO delegation ID (present for `AgentOnBehalfOf`).
    pub delegation_id: Option<String>,
    /// Payload schema version (e.g. `"1.0"`).
    pub schema_version: String,
    /// W3C `traceparent` header for distributed tracing.
    pub traceparent: String,
}

impl CloudEventHeaders {
    /// Constructs `CloudEventHeaders` directly from a verified `AuthorizedGrant`.
    pub fn from_grant(
        event_id: impl Into<String>,
        grant: &AuthorizedGrant,
        schema_version: impl Into<String>,
        traceparent: impl Into<String>,
    ) -> Self {
        Self {
            event_id: event_id.into(),
            actor_id: grant.principal.actor_id().to_owned(),
            subject_id: grant.principal.subject_id().map(|u| u.as_str().to_owned()),
            delegation_id: grant
                .principal
                .delegation_id()
                .map(|d| d.as_str().to_owned()),
            schema_version: schema_version.into(),
            traceparent: traceparent.into(),
        }
    }

    /// Reconstructs the first-order `Principal` ADT from OBO provenance headers.
    pub fn to_principal(&self, delegated_scopes: Vec<ActionName>) -> Result<Principal, KafkaError> {
        match (&self.subject_id, &self.delegation_id) {
            (Some(subject_raw), Some(deleg_raw)) => {
                let agent_id = AgentId::parse(&self.actor_id).map_err(|e| {
                    KafkaError::InvalidProvenance {
                        reason: format!("invalid agent actor_id: {e}"),
                    }
                })?;
                let subject = UserId::parse(subject_raw).map_err(|e| {
                    KafkaError::InvalidProvenance {
                        reason: format!("invalid subject_id: {e}"),
                    }
                })?;
                let delegation_id = DelegationId::parse(deleg_raw).map_err(|e| {
                    KafkaError::InvalidProvenance {
                        reason: format!("invalid delegation_id: {e}"),
                    }
                })?;
                Ok(Principal::AgentOnBehalfOf {
                    agent_id,
                    subject,
                    delegation_id,
                    scopes: delegated_scopes,
                })
            }
            (Some(subject_raw), None) => {
                if subject_raw != &self.actor_id {
                    return Err(KafkaError::InvalidProvenance {
                        reason: format!(
                            "subject_id '{subject_raw}' differs from actor_id '{}' without a delegation_id",
                            self.actor_id
                        ),
                    });
                }
                let user_id =
                    UserId::parse(&self.actor_id).map_err(|e| KafkaError::InvalidProvenance {
                        reason: format!("invalid human actor_id: {e}"),
                    })?;
                Ok(Principal::Human(user_id))
            }
            (None, None) => {
                let agent_id = AgentId::parse(&self.actor_id).map_err(|e| {
                    KafkaError::InvalidProvenance {
                        reason: format!("invalid autonomous agent actor_id: {e}"),
                    }
                })?;
                Ok(Principal::AgentAutonomous {
                    agent_id,
                    owner_team: "kafka-event-producer".to_owned(),
                })
            }
            (None, Some(_)) => Err(KafkaError::InvalidProvenance {
                reason: "delegation_id is present without subject_id".to_owned(),
            }),
        }
    }
}

/// Immutable Kafka event record with attached `CloudEventHeaders`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaMessage {
    /// Target Kafka topic.
    pub topic: TopicName,
    /// Partition key.
    pub key: String,
    /// `CloudEvents` provenance and distributed tracing headers.
    pub headers: CloudEventHeaders,
    /// JSON payload body.
    pub payload_json: String,
}

/// Outcome of consuming a Kafka message through `ScopedKafka::consume_with_cedar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// Message passed revocation + Cedar OBO checks and was handled cleanly.
    Processed {
        /// Deduplicated event ID.
        event_id: String,
    },
    /// Event ID was already processed previously; handler was skipped.
    Duplicate {
        /// Duplicate event ID.
        event_id: String,
    },
    /// Message failed provenance, revocation, Cedar authorization, or handler execution
    /// and was safely routed to the slice's DLQ (`portico.dlq.<slice>`).
    RoutedToDlq {
        /// Slice-owned DLQ topic where the message was recorded.
        dlq_topic: TopicName,
        /// Diagnostic reason for DLQ routing.
        reason: String,
    },
}

/// Security & authorization parameters required when re-evaluating Cedar on async Kafka consume.
pub struct ConsumeAuthContext<'a> {
    /// Active Cedar evaluator (slice + kernel merged policies).
    pub evaluator: &'a CedarEvaluator,
    /// Live OBO revocation store.
    pub revocations: &'a RevocationStore,
    /// Immutable audit ledger.
    pub audit: &'a AuditLedger,
    /// Cedar action required to execute the Kafka consumer handler.
    pub required_action: &'a ActionName,
    /// Target resource/dataset identifier for Cedar evaluation.
    pub dataset: &'a DatasetId,
    /// Columns subject to CLS evaluation (may be empty for non-columnar domain events).
    pub columns: &'a [ColumnName],
    /// Assigned roles for the human subject (if applicable).
    pub subject_roles: &'a [RoleName],
    /// Assigned roles for the acting agent (if applicable).
    pub agent_roles: &'a [RoleName],
    /// Delegated OBO action scopes valid for the delegation.
    pub delegated_scopes: &'a [ActionName],
    /// Whether explicit human-in-the-loop approval accompanied the event.
    pub has_human_approval: bool,
}

/// Errors produced by `ScopedKafka` configuration, topic isolation, or broker operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KafkaError {
    /// Slice attempted to produce to a topic outside its `portico.<slice>.*` ownership prefix.
    TopicOwnershipViolation {
        /// Owning vertical slice ID.
        slice_id: SliceId,
        /// Violating Kafka topic.
        topic: TopicName,
    },
    /// Topic was not declared in the slice manifest's `produces` or `consumes` allowlist.
    TopicNotDeclared {
        /// Owning vertical slice ID.
        slice_id: SliceId,
        /// Direction (`produce` or `consume`).
        direction: &'static str,
        /// Undeclared topic.
        topic: TopicName,
    },
    /// Malformed or contradictory `CloudEventHeaders` provenance.
    InvalidProvenance {
        /// Diagnostic reason.
        reason: String,
    },
    /// Underlying Kafka broker error.
    BrokerError(String),
}

impl fmt::Display for KafkaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TopicOwnershipViolation { slice_id, topic } => write!(
                f,
                "Kafka topic ownership violation: slice '{}' may only produce to 'portico.{}.*', not '{topic}'",
                slice_id.as_str(),
                slice_id.as_str()
            ),
            Self::TopicNotDeclared {
                slice_id,
                direction,
                topic,
            } => write!(
                f,
                "Kafka topic '{topic}' is not declared in slice '{}' {direction} allowlist",
                slice_id.as_str()
            ),
            Self::InvalidProvenance { reason } => {
                write!(f, "invalid CloudEvent OBO provenance: {reason}")
            }
            Self::BrokerError(msg) => write!(f, "Kafka broker error: {msg}"),
        }
    }
}

impl std::error::Error for KafkaError {}

// ---------------------------------------------------------------------------
// Pluggable KafkaBroker Trait + In-Memory Broker
// ---------------------------------------------------------------------------

/// Pluggable Kafka broker abstraction for `ScopedKafka`.
pub trait KafkaBroker: Send + Sync {
    /// Appends a message to its target topic and returns its assigned offset.
    fn publish(&self, message: KafkaMessage) -> Result<u64, String>;

    /// Returns a snapshot of all messages currently published to `topic`.
    fn messages_for_topic(&self, topic: &TopicName) -> Vec<KafkaMessage>;
}

/// Thread-safe in-memory `KafkaBroker` for deterministic testing and local execution.
#[derive(Debug, Clone, Default)]
pub struct InMemoryKafkaBroker {
    topics: Arc<RwLock<BTreeMap<TopicName, Vec<KafkaMessage>>>>,
}

impl InMemoryKafkaBroker {
    /// Creates an empty in-memory Kafka broker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all messages routed to a slice's Dead-Letter Queue (`portico.dlq.<slice>`).
    pub fn dlq_messages(&self, slice_id: &SliceId) -> Vec<KafkaMessage> {
        let dlq_topic =
            TopicName::parse(slice_id.kafka_dlq()).expect("SliceId::kafka_dlq produces valid topic");
        self.messages_for_topic(&dlq_topic)
    }
}

impl KafkaBroker for InMemoryKafkaBroker {
    fn publish(&self, message: KafkaMessage) -> Result<u64, String> {
        let mut guard = self
            .topics
            .write()
            .expect("InMemoryKafkaBroker lock poisoned");
        let log = guard.entry(message.topic.clone()).or_default();
        let offset = u64::try_from(log.len()).unwrap_or(u64::MAX);
        log.push(message);
        Ok(offset)
    }

    fn messages_for_topic(&self, topic: &TopicName) -> Vec<KafkaMessage> {
        self.topics
            .read()
            .expect("InMemoryKafkaBroker lock poisoned")
            .get(topic)
            .cloned()
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// ScopedKafka Capability Handle
// ---------------------------------------------------------------------------

/// Slice-scoped Kafka producer/consumer capability handle with a crate-private
/// constructor (`for_slice`).
#[derive(Clone)]
pub struct ScopedKafka {
    slice_id: SliceId,
    allowed_produces: BTreeSet<TopicName>,
    allowed_consumes: BTreeSet<TopicName>,
    broker: Arc<dyn KafkaBroker>,
    processed_event_ids: Arc<RwLock<BTreeSet<String>>>,
}

impl fmt::Debug for ScopedKafka {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedKafka")
            .field("slice_id", &self.slice_id)
            .field("allowed_produces", &self.allowed_produces)
            .field("allowed_consumes", &self.allowed_consumes)
            .finish_non_exhaustive()
    }
}

impl ScopedKafka {
    /// Crate-private capability constructor minted exclusively by the Platform Kernel.
    pub(crate) fn for_slice(
        slice_id: SliceId,
        allowed_produces: Vec<TopicName>,
        allowed_consumes: Vec<TopicName>,
        broker: Arc<dyn KafkaBroker>,
    ) -> Self {
        Self {
            slice_id,
            allowed_produces: allowed_produces.into_iter().collect(),
            allowed_consumes: allowed_consumes.into_iter().collect(),
            broker,
            processed_event_ids: Arc::new(RwLock::new(BTreeSet::new())),
        }
    }

    /// Returns the owning vertical slice ID.
    pub fn slice_id(&self) -> &SliceId {
        &self.slice_id
    }

    /// Returns this slice's Dead-Letter Queue topic (`portico.dlq.<slice>`).
    pub fn dlq_topic(&self) -> TopicName {
        TopicName::parse(self.slice_id.kafka_dlq())
            .expect("SliceId::kafka_dlq always produces a valid TopicName")
    }

    /// Produces a message to a slice-owned Kafka topic, enforcing:
    /// 1. Topic ownership (`topic` MUST start with `portico.<slice_id>.`).
    /// 2. Manifest allowlist (`topic` MUST be in `allowed_produces`).
    /// 3. Automatic `CloudEventHeaders` attachment from `grant`.
    #[allow(clippy::too_many_arguments)]
    pub fn produce(
        &self,
        topic: &TopicName,
        key: impl Into<String>,
        payload_json: impl Into<String>,
        grant: &AuthorizedGrant,
        event_id: impl Into<String>,
        schema_version: impl Into<String>,
        traceparent: impl Into<String>,
    ) -> Result<KafkaMessage, KafkaError> {
        let required_prefix = format!("portico.{}.", self.slice_id.as_str());
        if !topic.as_str().starts_with(&required_prefix) {
            return Err(KafkaError::TopicOwnershipViolation {
                slice_id: self.slice_id.clone(),
                topic: topic.clone(),
            });
        }
        if !self.allowed_produces.contains(topic) {
            return Err(KafkaError::TopicNotDeclared {
                slice_id: self.slice_id.clone(),
                direction: "produce",
                topic: topic.clone(),
            });
        }

        let headers = CloudEventHeaders::from_grant(event_id, grant, schema_version, traceparent);
        let message = KafkaMessage {
            topic: topic.clone(),
            key: key.into(),
            headers,
            payload_json: payload_json.into(),
        };

        self.broker
            .publish(message.clone())
            .map_err(KafkaError::BrokerError)?;
        Ok(message)
    }

    /// Consumes a Kafka message with full async confused-deputy protection:
    /// 1. Validates `message.topic` is declared in `allowed_consumes`.
    /// 2. Deduplicates by `message.headers.event_id`.
    /// 3. Reconstructs OBO `Principal` provenance from `CloudEventHeaders`.
    /// 4. Re-evaluates `RevocationStore` AND Cedar (`AuthPipeline`) BEFORE invoking `handler`.
    /// 5. Routes provenance errors, revocations, Cedar denials, and handler failures to
    ///    the slice's DLQ (`portico.dlq.<slice>`) while recording immutable audit entries.
    pub fn consume_with_cedar(
        &self,
        message: &KafkaMessage,
        auth: &ConsumeAuthContext<'_>,
        handler: impl FnOnce(&KafkaMessage, &AuthorizedGrant) -> Result<(), String>,
    ) -> Result<ConsumeOutcome, KafkaError> {
        if !self.allowed_consumes.contains(&message.topic) {
            return Err(KafkaError::TopicNotDeclared {
                slice_id: self.slice_id.clone(),
                direction: "consume",
                topic: message.topic.clone(),
            });
        }

        // 1. Idempotency deduplication by event_id.
        if self
            .processed_event_ids
            .read()
            .expect("processed_event_ids lock poisoned")
            .contains(&message.headers.event_id)
        {
            return Ok(ConsumeOutcome::Duplicate {
                event_id: message.headers.event_id.clone(),
            });
        }

        // 2. Reconstruct OBO provenance from CloudEventHeaders.
        let principal = match message
            .headers
            .to_principal(auth.delegated_scopes.to_vec())
        {
            Ok(p) => p,
            Err(err) => {
                let reason = err.to_string();
                return self.route_to_dlq(message, reason);
            }
        };

        // 3. Re-check RevocationStore BEFORE Cedar/handler execution.
        let current_epoch = auth.revocations.current_epoch();
        if let Err(rev_err) = auth
            .revocations
            .check(current_epoch, principal.delegation_id())
        {
            let reason = rev_err.to_string();
            auth.audit.record_for_principal(
                &principal,
                auth.required_action.clone(),
                message.topic.as_str(),
                AuditDecision::Revoked,
                Vec::new(),
                &reason,
            );
            return self.route_to_dlq(message, reason);
        }

        // 4. Re-evaluate Cedar via Typestate AuthPipeline (prevents confused-deputy escalation).
        let authorized = match AuthPipeline::new()
            .authenticate(
                principal.clone(),
                auth.subject_roles.to_vec(),
                auth.agent_roles.to_vec(),
            )
            .evaluate(
                auth.evaluator,
                auth.required_action,
                auth.dataset,
                auth.columns,
                auth.has_human_approval,
            ) {
            Ok(pipeline) => pipeline,
            Err(cap_err) => {
                let reason = cap_err.to_string();
                auth.audit.record_for_principal(
                    &principal,
                    auth.required_action.clone(),
                    message.topic.as_str(),
                    AuditDecision::Deny,
                    Vec::new(),
                    &reason,
                );
                return self.route_to_dlq(message, reason);
            }
        };

        // 5. Mint Wlaschin ActionCapability and execute consumer handler.
        let capability = match authorized
            .mint_capability::<()>(auth.revocations.clone(), auth.audit.clone())
        {
            Ok(cap) => cap,
            Err(cap_err) => {
                return self.route_to_dlq(message, cap_err.to_string());
            }
        };

        match capability.execute(|grant| handler(message, grant).map_err(CapError::ExecutionFailed))
        {
            Ok(()) => {
                self.processed_event_ids
                    .write()
                    .expect("processed_event_ids lock poisoned")
                    .insert(message.headers.event_id.clone());
                Ok(ConsumeOutcome::Processed {
                    event_id: message.headers.event_id.clone(),
                })
            }
            Err(cap_err) => self.route_to_dlq(message, cap_err.to_string()),
        }
    }

    fn route_to_dlq(
        &self,
        original: &KafkaMessage,
        reason: String,
    ) -> Result<ConsumeOutcome, KafkaError> {
        let dlq_topic = self.dlq_topic();
        let mut dlq_payload = String::from("{\"original_topic\":");
        write_escaped_str(&mut dlq_payload, original.topic.as_str());
        dlq_payload.push_str(",\"event_id\":");
        write_escaped_str(&mut dlq_payload, &original.headers.event_id);
        dlq_payload.push_str(",\"reason\":");
        write_escaped_str(&mut dlq_payload, &reason);
        dlq_payload.push_str(",\"original_payload\":");
        write_escaped_str(&mut dlq_payload, &original.payload_json);
        dlq_payload.push('}');

        let dlq_msg = KafkaMessage {
            topic: dlq_topic.clone(),
            key: original.key.clone(),
            headers: original.headers.clone(),
            payload_json: dlq_payload,
        };
        self.broker
            .publish(dlq_msg)
            .map_err(KafkaError::BrokerError)?;

        Ok(ConsumeOutcome::RoutedToDlq { dlq_topic, reason })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use portico_core::{PolicySet, RoleRegistry};

    fn test_evaluator() -> CedarEvaluator {
        let policies = PolicySet::parse(
            r#"
            @id("permit-sync")
            permit (
                principal in Role::"data_steward",
                action == Action::"SyncCatalog",
                resource
            );
            @id("forbid-agent-without-approval")
            forbid (
                principal is Agent,
                action == Action::"SyncCatalog",
                resource
            )
            unless { context.has_human_approval == true };
            "#,
        )
        .expect("valid cedar");
        CedarEvaluator::new(policies, RoleRegistry::default_portico())
    }

    fn mint_obo_grant(evaluator: &CedarEvaluator) -> AuthorizedGrant {
        let principal = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-2").unwrap(),
            subject: UserId::parse("bob").unwrap(),
            delegation_id: DelegationId::parse("del-88").unwrap(),
            scopes: vec![ActionName::parse("Action::SyncCatalog").unwrap()],
        };
        let roles = vec![RoleName::parse("data_steward").unwrap()];
        AuthPipeline::new()
            .authenticate(principal, roles.clone(), roles)
            .evaluate(
                evaluator,
                &ActionName::parse("Action::SyncCatalog").unwrap(),
                &DatasetId::parse("catalog.datasets").unwrap(),
                &[],
                true,
            )
            .expect("authorized")
            .into_grant()
    }

    #[test]
    fn scoped_kafka_enforces_topic_ownership_and_propagates_obo_headers() {
        let broker = Arc::new(InMemoryKafkaBroker::new());
        let evaluator = test_evaluator();
        let grant = mint_obo_grant(&evaluator);

        let own_topic = TopicName::parse("portico.access_requests.approved.v1").unwrap();
        let other_slice_topic = TopicName::parse("portico.trading.executed.v1").unwrap();
        let undeclared_own_topic = TopicName::parse("portico.access_requests.undeclared.v1").unwrap();

        let kafka = ScopedKafka::for_slice(
            SliceId::parse("access_requests").unwrap(),
            vec![own_topic.clone()],
            vec![],
            Arc::clone(&broker) as Arc<dyn KafkaBroker>,
        );

        // Producing to another slice's topic must fail with TopicOwnershipViolation.
        let err = kafka
            .produce(
                &other_slice_topic,
                "k1",
                "{}",
                &grant,
                "ev-bad",
                "1.0",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .expect_err("cross-slice produce must fail");
        assert!(matches!(err, KafkaError::TopicOwnershipViolation { .. }));

        // Producing to an undeclared topic even inside own prefix must fail with TopicNotDeclared.
        let err_undeclared = kafka
            .produce(
                &undeclared_own_topic,
                "k1",
                "{}",
                &grant,
                "ev-undeclared",
                "1.0",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .expect_err("undeclared produce must fail");
        assert!(matches!(err_undeclared, KafkaError::TopicNotDeclared { .. }));

        // Valid owned & declared topic succeeds and automatically attaches OBO CloudEventHeaders.
        let msg = kafka
            .produce(
                &own_topic,
                "req-9",
                r#"{"request_id":"req-9"}"#,
                &grant,
                "ev-100",
                "1.0",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .expect("owned produce succeeds");

        assert_eq!(msg.headers.event_id, "ev-100");
        assert_eq!(msg.headers.actor_id, "copilot-2");
        assert_eq!(msg.headers.subject_id.as_deref(), Some("bob"));
        assert_eq!(msg.headers.delegation_id.as_deref(), Some("del-88"));
        assert_eq!(broker.messages_for_topic(&own_topic).len(), 1);
    }

    #[test]
    fn consume_with_cedar_blocks_confused_deputy_and_revocations_and_routes_to_dlq() {
        let broker = Arc::new(InMemoryKafkaBroker::new());
        let evaluator = test_evaluator();
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();

        let consumed_topic = TopicName::parse("portico.catalog.dataset.updated.v1").unwrap();
        let slice_id = SliceId::parse("access_requests").unwrap();
        let kafka = ScopedKafka::for_slice(
            slice_id.clone(),
            vec![],
            vec![consumed_topic.clone()],
            Arc::clone(&broker) as Arc<dyn KafkaBroker>,
        );

        let action = ActionName::parse("Action::SyncCatalog").unwrap();
        let dataset = DatasetId::parse("catalog.datasets").unwrap();
        let steward_roles = vec![RoleName::parse("data_steward").unwrap()];
        let scopes = vec![action.clone()];

        let make_msg = |event_id: &str, delegation_id: &str| KafkaMessage {
            topic: consumed_topic.clone(),
            key: "ds-1".to_owned(),
            headers: CloudEventHeaders {
                event_id: event_id.to_owned(),
                actor_id: "copilot-2".to_owned(),
                subject_id: Some("bob".to_owned()),
                delegation_id: Some(delegation_id.to_owned()),
                schema_version: "1.0".to_owned(),
                traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
            },
            payload_json: r#"{"dataset":"caspian.trades"}"#.to_owned(),
        };

        // 1. Confused deputy check: agent WITHOUT human approval must be denied by Cedar and routed to DLQ!
        let handler_calls = AtomicUsize::new(0);
        let auth_no_approval = ConsumeAuthContext {
            evaluator: &evaluator,
            revocations: &revocations,
            audit: &audit,
            required_action: &action,
            dataset: &dataset,
            columns: &[],
            subject_roles: &steward_roles,
            agent_roles: &steward_roles,
            delegated_scopes: &scopes,
            has_human_approval: false,
        };
        let denied = kafka
            .consume_with_cedar(&make_msg("ev-denied", "del-88"), &auth_no_approval, |_, _| {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("DLQ routing succeeds");
        assert!(matches!(denied, ConsumeOutcome::RoutedToDlq { .. }));
        assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
        assert_eq!(broker.dlq_messages(&slice_id).len(), 1);

        // 2. Authorized OBO message WITH human approval processes once and deduplicates replay.
        let auth_approved = ConsumeAuthContext {
            has_human_approval: true,
            ..auth_no_approval
        };
        let msg_ok = make_msg("ev-ok-1", "del-88");
        let first = kafka
            .consume_with_cedar(&msg_ok, &auth_approved, |_, grant| {
                assert_eq!(grant.principal.actor_id(), "copilot-2");
                handler_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("processed");
        assert_eq!(
            first,
            ConsumeOutcome::Processed {
                event_id: "ev-ok-1".to_owned()
            }
        );

        let replay = kafka
            .consume_with_cedar(&msg_ok, &auth_approved, |_, _| {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("deduplicated");
        assert_eq!(
            replay,
            ConsumeOutcome::Duplicate {
                event_id: "ev-ok-1".to_owned()
            }
        );
        assert_eq!(handler_calls.load(Ordering::SeqCst), 1);

        // 3. Revoking delegation routes subsequent async Kafka messages directly to DLQ!
        revocations.revoke_delegation(DelegationId::parse("del-88").unwrap());
        let revoked_outcome = kafka
            .consume_with_cedar(&make_msg("ev-revoked", "del-88"), &auth_approved, |_, _| {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("revoked routed to DLQ");
        assert!(matches!(
            revoked_outcome,
            ConsumeOutcome::RoutedToDlq { ref dlq_topic, .. }
            if dlq_topic.as_str() == "portico.dlq.access_requests"
        ));
        assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
        assert_eq!(broker.dlq_messages(&slice_id).len(), 2);

        // Audit ledger captured Deny, Allow, and Revoked in order.
        let decisions: Vec<AuditDecision> = audit.snapshot().iter().map(|r| r.decision).collect();
        assert_eq!(
            decisions,
            vec![AuditDecision::Deny, AuditDecision::Allow, AuditDecision::Revoked]
        );
    }

    #[test]
    fn consume_routes_malformed_provenance_and_handler_errors_to_dlq_without_poisoning_dedup() {
        let broker = Arc::new(InMemoryKafkaBroker::new());
        let evaluator = test_evaluator();
        let revocations = RevocationStore::new();
        let audit = AuditLedger::new();

        let topic = TopicName::parse("portico.catalog.dataset.updated.v1").unwrap();
        let slice_id = SliceId::parse("access_requests").unwrap();
        let kafka = ScopedKafka::for_slice(
            slice_id.clone(),
            vec![],
            vec![topic.clone()],
            Arc::clone(&broker) as Arc<dyn KafkaBroker>,
        );

        let action = ActionName::parse("Action::SyncCatalog").unwrap();
        let dataset = DatasetId::parse("catalog.datasets").unwrap();
        let steward_roles = vec![RoleName::parse("data_steward").unwrap()];
        let scopes = vec![action.clone()];
        let auth = ConsumeAuthContext {
            evaluator: &evaluator,
            revocations: &revocations,
            audit: &audit,
            required_action: &action,
            dataset: &dataset,
            columns: &[],
            subject_roles: &steward_roles,
            agent_roles: &steward_roles,
            delegated_scopes: &scopes,
            has_human_approval: true,
        };

        // 1. Malformed provenance: delegation_id present without subject_id -> DLQ.
        let bad_msg = KafkaMessage {
            topic: topic.clone(),
            key: "k1".to_owned(),
            headers: CloudEventHeaders {
                event_id: "ev-bad-prov".to_owned(),
                actor_id: "copilot-2".to_owned(),
                subject_id: None,
                delegation_id: Some("del-orphan".to_owned()),
                schema_version: "1.0".to_owned(),
                traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
            },
            payload_json: "{}".to_owned(),
        };
        let bad_res = kafka
            .consume_with_cedar(&bad_msg, &auth, |_, _| Ok(()))
            .expect("routed to dlq");
        assert!(matches!(bad_res, ConsumeOutcome::RoutedToDlq { .. }));
        assert_eq!(broker.dlq_messages(&slice_id).len(), 1);

        // 2. Transient handler error routes to DLQ without marking event_id as processed,
        //    allowing subsequent re-drive to succeed.
        let human_msg = KafkaMessage {
            topic,
            key: "k2".to_owned(),
            headers: CloudEventHeaders {
                event_id: "ev-retryable".to_owned(),
                actor_id: "alice".to_owned(),
                subject_id: Some("alice".to_owned()),
                delegation_id: None,
                schema_version: "1.0".to_owned(),
                traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
            },
            payload_json: "{}".to_owned(),
        };
        let fail_res = kafka
            .consume_with_cedar(&human_msg, &auth, |_, _| Err("transient timeout".to_owned()))
            .expect("failed handler routes to dlq");
        assert!(matches!(fail_res, ConsumeOutcome::RoutedToDlq { .. }));
        assert_eq!(broker.dlq_messages(&slice_id).len(), 2);

        let retry_res = kafka
            .consume_with_cedar(&human_msg, &auth, |_, _| Ok(()))
            .expect("re-drive succeeds");
        assert_eq!(
            retry_res,
            ConsumeOutcome::Processed {
                event_id: "ev-retryable".to_owned()
            }
        );
    }
}
