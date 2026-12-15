//! Transactional Outbox Relay Worker (`portico_kernel.portico_outbox` → Kafka, Qdrant Search, Valkey).
//!
//! Drains pending [`OutboxRecord`] entries committed atomically via [`ScopedPg::tx_with_outbox`],
//! delivers each entry to its target backing-store adapter (`KafkaBroker`, `SearchBackend`,
//! `ValkeyBackend`), preserves full OBO provenance (`actor_id`, `subject_id`, `delegation_id`),
//! marks delivered rows via [`PgBackend::mark_outbox_delivered`], and exposes cumulative
//! telemetry via [`RelayMetrics`].

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use portico_core::{ActionName, DatasetId};

use crate::json_util::now_unix_secs;
use crate::kafka::{CloudEventHeaders, KafkaBroker, KafkaMessage};
use crate::search::{SearchBackend, SearchDocument};
use crate::storage::{OutboxRecord, OutboxTarget, PgBackend, ValkeyBackend};

/// Summary of a single [`OutboxRelay::relay_once`] drain pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelayBatchReport {
    /// Number of Kafka events published.
    pub kafka_delivered: usize,
    /// Number of search documents upserted.
    pub search_upserted: usize,
    /// Number of search documents deleted.
    pub search_deleted: usize,
    /// Number of Valkey pub/sub notifications written.
    pub valkey_delivered: usize,
    /// Number of outbox entries that failed delivery (left pending for retry).
    pub failed: usize,
    /// Outbox IDs successfully marked delivered in this batch.
    pub delivered_ids: Vec<u64>,
    /// Diagnostic errors captured for any failed entries.
    pub errors: Vec<String>,
}

impl RelayBatchReport {
    /// Total records successfully delivered in this pass.
    pub fn total_delivered(&self) -> usize {
        self.delivered_ids.len()
    }
}

/// Cumulative metrics tracked across all relay passes (exposed in `/api/kernel`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelayMetrics {
    /// Total number of `relay_once` passes executed.
    pub total_runs: u64,
    /// Total outbox records successfully delivered & marked done.
    pub total_delivered: u64,
    /// Total Kafka outbox events delivered.
    pub kafka_delivered: u64,
    /// Total Qdrant/search upserts delivered.
    pub search_upserted: u64,
    /// Total Qdrant/search deletes delivered.
    pub search_deleted: u64,
    /// Total Valkey pub/sub notifications delivered.
    pub valkey_delivered: u64,
    /// Total delivery failures observed.
    pub failed: u64,
    /// Unix timestamp of the most recent relay pass (`0` if never run).
    pub last_run_unix: u64,
}

/// Pluggable zero-dependency Transactional Outbox Relay Worker.
pub struct OutboxRelay {
    pg: Arc<dyn PgBackend>,
    kafka: Arc<dyn KafkaBroker>,
    search: Arc<dyn SearchBackend>,
    valkey: Arc<dyn ValkeyBackend>,
    metrics: Arc<RwLock<RelayMetrics>>,
}

impl Clone for OutboxRelay {
    fn clone(&self) -> Self {
        Self {
            pg: Arc::clone(&self.pg),
            kafka: Arc::clone(&self.kafka),
            search: Arc::clone(&self.search),
            valkey: Arc::clone(&self.valkey),
            metrics: Arc::clone(&self.metrics),
        }
    }
}

impl OutboxRelay {
    /// Creates an [`OutboxRelay`] wired to the active backing-store trait objects.
    pub fn new(
        pg: Arc<dyn PgBackend>,
        kafka: Arc<dyn KafkaBroker>,
        search: Arc<dyn SearchBackend>,
        valkey: Arc<dyn ValkeyBackend>,
    ) -> Self {
        Self {
            pg,
            kafka,
            search,
            valkey,
            metrics: Arc::new(RwLock::new(RelayMetrics::default())),
        }
    }

    /// Returns a snapshot of cumulative relay metrics.
    pub fn metrics(&self) -> RelayMetrics {
        self.metrics
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns the current number of undelivered outbox records waiting in `PgBackend`.
    pub fn pending_count(&self) -> usize {
        self.pg.pending_outbox().len()
    }

    /// Drains all currently pending outbox records, dispatching each to its backing store and
    /// marking successfully delivered rows in `PgBackend`.
    pub fn relay_once(&self) -> RelayBatchReport {
        let pending = self.pg.pending_outbox();
        let mut report = RelayBatchReport::default();

        for rec in pending {
            match self.deliver_one(&rec) {
                Ok(kind) => match self.pg.mark_outbox_delivered(rec.id) {
                    Ok(()) => {
                        report.delivered_ids.push(rec.id);
                        match kind {
                            DeliveredKind::Kafka => report.kafka_delivered += 1,
                            DeliveredKind::SearchUpsert => report.search_upserted += 1,
                            DeliveredKind::SearchDelete => report.search_deleted += 1,
                            DeliveredKind::Valkey => report.valkey_delivered += 1,
                        }
                    }
                    Err(err) => {
                        report.failed += 1;
                        report
                            .errors
                            .push(format!("outbox #{} mark_delivered failed: {err}", rec.id));
                    }
                },
                Err(err) => {
                    report.failed += 1;
                    report
                        .errors
                        .push(format!("outbox #{} delivery failed: {err}", rec.id));
                }
            }
        }

        if let Ok(mut guard) = self.metrics.write() {
            guard.total_runs += 1;
            guard.total_delivered += report.delivered_ids.len() as u64;
            guard.kafka_delivered += report.kafka_delivered as u64;
            guard.search_upserted += report.search_upserted as u64;
            guard.search_deleted += report.search_deleted as u64;
            guard.valkey_delivered += report.valkey_delivered as u64;
            guard.failed += report.failed as u64;
            guard.last_run_unix = now_unix_secs();
        }

        report
    }

    fn deliver_one(&self, rec: &OutboxRecord) -> Result<DeliveredKind, String> {
        match &rec.target {
            OutboxTarget::Kafka {
                topic,
                key,
                payload_json,
            } => {
                let msg = KafkaMessage {
                    topic: topic.clone(),
                    key: key.clone(),
                    payload_json: payload_json.clone(),
                    headers: CloudEventHeaders {
                        event_id: format!("outbox-{}", rec.id),
                        actor_id: rec.actor_id.clone(),
                        subject_id: rec.subject_id.clone(),
                        delegation_id: rec.delegation_id.clone(),
                        schema_version: "1.0".to_owned(),
                        traceparent:
                            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902c0-01".to_owned(),
                    },
                };
                self.kafka.publish(msg)?;
                Ok(DeliveredKind::Kafka)
            }
            OutboxTarget::SearchUpsert {
                entity_type,
                entity_id,
                payload_json,
            } => {
                let doc = outbox_to_search_doc(rec, entity_type, entity_id, payload_json);
                self.search.upsert(doc);
                Ok(DeliveredKind::SearchUpsert)
            }
            OutboxTarget::SearchDelete { entity_id, .. } => {
                let _ = self.search.delete(entity_id);
                Ok(DeliveredKind::SearchDelete)
            }
            OutboxTarget::ValkeyPubSub {
                channel,
                payload_json,
            } => {
                let key = format!("portico:kernel:pubsub:{channel}:{}", rec.id);
                self.valkey.set(&key, payload_json, Some(300))?;
                Ok(DeliveredKind::Valkey)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum DeliveredKind {
    Kafka,
    SearchUpsert,
    SearchDelete,
    Valkey,
}

fn outbox_to_search_doc(
    rec: &OutboxRecord,
    entity_type: &str,
    entity_id: &str,
    payload_json: &str,
) -> SearchDocument {
    let mut facets = BTreeMap::new();
    facets.insert("entity_type".to_owned(), entity_type.to_owned());
    facets.insert("slice_id".to_owned(), rec.slice_id.as_str().to_owned());

    let mut allowed = vec![
        "Role::data_owner".to_owned(),
        "Role::data_governor".to_owned(),
        format!("user:{}", rec.actor_id),
    ];
    if let Some(sub) = &rec.subject_id {
        allowed.push(format!("user:{sub}"));
    }

    let dataset = DatasetId::parse(format!("{}.{entity_type}", rec.slice_id.as_str()))
        .unwrap_or_else(|_| DatasetId::parse("portico.outbox").expect("valid fallback dataset"));

    SearchDocument {
        id: entity_id.to_owned(),
        slice_id: rec.slice_id.clone(),
        entity_type: entity_type.to_owned(),
        title: format!("{entity_id} ({entity_type})"),
        body: payload_json.to_owned(),
        keywords: vec![
            entity_id.to_owned(),
            entity_type.to_owned(),
            rec.slice_id.as_str().to_owned(),
            rec.actor_id.clone(),
        ],
        facets,
        allowed_principals: allowed,
        required_action: ActionName::parse("Action::Search").expect("valid constant action"),
        dataset,
        deep_link_route: format!("/{}", rec.slice_id.as_str().replace('_', "-")),
        drawer_supported: true,
        pin_widget_id: None,
        metadata: crate::search::SearchDocMetadata::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kafka::InMemoryKafkaBroker;
    use crate::search::InMemorySearchBackend;
    use crate::storage::{InMemoryPgBackend, InMemoryValkeyBackend, PendingOutboxEntry};
    use portico_core::{SliceId, TopicName};

    #[test]
    fn outbox_relay_drains_all_four_target_kinds_once_and_updates_metrics() {
        let pg = Arc::new(InMemoryPgBackend::new());
        let kafka = Arc::new(InMemoryKafkaBroker::new());
        let search = Arc::new(InMemorySearchBackend::new());
        let valkey = Arc::new(InMemoryValkeyBackend::new());

        let slice = SliceId::parse("access_requests").unwrap();
        let topic = TopicName::parse("portico.access_requests.approved.v1").unwrap();

        pg.execute_tx(
            "slice_access_requests",
            vec![],
            vec![
                PendingOutboxEntry {
                    slice_id: slice.clone(),
                    actor_id: "alice".to_owned(),
                    subject_id: None,
                    delegation_id: None,
                    target: OutboxTarget::Kafka {
                        topic: topic.clone(),
                        key: "REQ-1".to_owned(),
                        payload_json: "{\"status\":\"approved\"}".to_owned(),
                    },
                },
                PendingOutboxEntry {
                    slice_id: slice.clone(),
                    actor_id: "alice".to_owned(),
                    subject_id: None,
                    delegation_id: None,
                    target: OutboxTarget::SearchUpsert {
                        entity_type: "access_request".to_owned(),
                        entity_id: "REQ-1".to_owned(),
                        payload_json: "{\"status\":\"approved\"}".to_owned(),
                    },
                },
                PendingOutboxEntry {
                    slice_id: slice.clone(),
                    actor_id: "alice".to_owned(),
                    subject_id: None,
                    delegation_id: None,
                    target: OutboxTarget::ValkeyPubSub {
                        channel: "approvals".to_owned(),
                        payload_json: "{\"req\":\"REQ-1\"}".to_owned(),
                    },
                },
            ],
        )
        .unwrap();

        let relay = OutboxRelay::new(
            Arc::clone(&pg) as Arc<dyn PgBackend>,
            Arc::clone(&kafka) as Arc<dyn KafkaBroker>,
            Arc::clone(&search) as Arc<dyn SearchBackend>,
            Arc::clone(&valkey) as Arc<dyn ValkeyBackend>,
        );

        assert_eq!(relay.pending_count(), 3);
        let batch1 = relay.relay_once();
        assert_eq!(batch1.total_delivered(), 3);
        assert_eq!(batch1.kafka_delivered, 1);
        assert_eq!(batch1.search_upserted, 1);
        assert_eq!(batch1.valkey_delivered, 1);
        assert_eq!(batch1.failed, 0);
        assert_eq!(relay.pending_count(), 0);

        // Verify downstream adapters received the exact relayed payloads.
        assert_eq!(kafka.messages_for_topic(&topic).len(), 1);
        assert_eq!(search.all_documents().len(), 1);
        assert_eq!(search.all_documents()[0].id, "REQ-1");
        assert_eq!(
            valkey.get("portico:kernel:pubsub:approvals:3").unwrap().as_deref(),
            Some("{\"req\":\"REQ-1\"}")
        );

        // Second pass is an idempotent no-op (no double delivery).
        let batch2 = relay.relay_once();
        assert_eq!(batch2.total_delivered(), 0);
        assert_eq!(kafka.messages_for_topic(&topic).len(), 1);

        // Now enqueue a SearchDelete and verify it removes REQ-1 from SearchBackend.
        pg.execute_tx(
            "slice_access_requests",
            vec![],
            vec![PendingOutboxEntry {
                slice_id: slice,
                actor_id: "carol".to_owned(),
                subject_id: None,
                delegation_id: None,
                target: OutboxTarget::SearchDelete {
                    entity_type: "access_request".to_owned(),
                    entity_id: "REQ-1".to_owned(),
                },
            }],
        )
        .unwrap();
        let batch3 = relay.relay_once();
        assert_eq!(batch3.search_deleted, 1);
        assert!(search.all_documents().is_empty());

        let m = relay.metrics();
        assert_eq!(m.total_runs, 3);
        assert_eq!(m.total_delivered, 4);
        assert_eq!(m.kafka_delivered, 1);
        assert_eq!(m.search_upserted, 1);
        assert_eq!(m.search_deleted, 1);
        assert_eq!(m.valkey_delivered, 1);
        assert_eq!(m.failed, 0);
    }
}
