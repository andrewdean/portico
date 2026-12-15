//! Real Redpanda / Kafka Pandaproxy HTTP REST v3 adapter implementing `KafkaBroker`.
//!
//! Publishes full `CloudEvents` OBO provenance envelopes to `POST /topics/{topic}`
//! (`Content-Type: application/vnd.kafka.json.v2+json`), returns the real broker-assigned
//! offset, and mirrors published messages locally for `/api/kernel` telemetry snapshots.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use portico_core::TopicName;

use crate::adapters::http_client::{HttpEndpoint, send_http1};
use crate::json_util::write_escaped_str;
use crate::kafka::{KafkaBroker, KafkaMessage};

/// Validated Redpanda Pandaproxy HTTP REST configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedpandaConfig {
    endpoint: HttpEndpoint,
    timeout: Duration,
}

const DEFAULT_REDPANDA_HTTP_PORT: u16 = 18082;
const DEFAULT_REDPANDA_TIMEOUT: Duration = Duration::from_secs(3);

impl RedpandaConfig {
    /// Parses a Redpanda Pandaproxy URL (e.g. `http://127.0.0.1:18082`).
    pub fn parse_url(raw: &str) -> Result<Self, String> {
        Ok(Self {
            endpoint: HttpEndpoint::parse(raw, DEFAULT_REDPANDA_HTTP_PORT)?,
            timeout: DEFAULT_REDPANDA_TIMEOUT,
        })
    }

    /// Returns the redacted HTTP endpoint URL.
    pub fn redacted_url(&self) -> String {
        self.endpoint.redacted_url()
    }
}

/// Real Redpanda Pandaproxy HTTP REST v3 `KafkaBroker`.
#[derive(Debug, Clone)]
pub struct RedpandaKafkaBroker {
    config: RedpandaConfig,
    mirror: Arc<RwLock<BTreeMap<TopicName, Vec<KafkaMessage>>>>,
}

impl RedpandaKafkaBroker {
    /// Creates a new `RedpandaKafkaBroker` targeting Pandaproxy HTTP REST.
    pub fn new(config: RedpandaConfig) -> Self {
        Self {
            config,
            mirror: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Returns the redacted Pandaproxy URL.
    pub fn redacted_url(&self) -> String {
        self.config.redacted_url()
    }

    /// Probes Pandaproxy readiness via `GET /topics`.
    pub fn ping(&self) -> Result<(), String> {
        let resp = send_http1(
            &self.config.endpoint,
            "GET",
            "/topics",
            &[("Accept", "application/vnd.kafka.v2+json")],
            None,
            self.config.timeout,
        )?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(format!("Redpanda Pandaproxy /topics returned HTTP {}", resp.status))
        }
    }
}

impl KafkaBroker for RedpandaKafkaBroker {
    fn publish(&self, message: KafkaMessage) -> Result<u64, String> {
        let path = format!("/topics/{}", message.topic.as_str());
        let body = serialize_pandaproxy_record(&message);
        let resp = send_http1(
            &self.config.endpoint,
            "POST",
            &path,
            &[
                ("Content-Type", "application/vnd.kafka.json.v2+json"),
                ("Accept", "application/vnd.kafka.v2+json"),
            ],
            Some(&body),
            self.config.timeout,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "Redpanda publish to '{}' failed with HTTP {}: {}",
                message.topic.as_str(),
                resp.status,
                resp.body
            ));
        }

        let offset = parse_first_offset(&resp.body).unwrap_or(0);
        let mut guard = self
            .mirror
            .write()
            .map_err(|_| "RedpandaKafkaBroker mirror lock poisoned".to_owned())?;
        guard
            .entry(message.topic.clone())
            .or_default()
            .push(message);
        Ok(offset)
    }

    fn messages_for_topic(&self, topic: &TopicName) -> Vec<KafkaMessage> {
        self.mirror
            .read()
            .ok()
            .and_then(|g| g.get(topic).cloned())
            .unwrap_or_default()
    }
}

fn serialize_pandaproxy_record(msg: &KafkaMessage) -> String {
    let mut out = String::from("{\"records\":[{\"key\":");
    write_escaped_str(&mut out, &msg.key);
    out.push_str(",\"value\":{\"event_id\":");
    write_escaped_str(&mut out, &msg.headers.event_id);
    out.push_str(",\"actor_id\":");
    write_escaped_str(&mut out, &msg.headers.actor_id);
    out.push_str(",\"subject_id\":");
    match &msg.headers.subject_id {
        Some(s) => write_escaped_str(&mut out, s),
        None => out.push_str("null"),
    }
    out.push_str(",\"delegation_id\":");
    match &msg.headers.delegation_id {
        Some(d) => write_escaped_str(&mut out, d),
        None => out.push_str("null"),
    }
    out.push_str(",\"schema_version\":");
    write_escaped_str(&mut out, &msg.headers.schema_version);
    out.push_str(",\"traceparent\":");
    write_escaped_str(&mut out, &msg.headers.traceparent);
    out.push_str(",\"payload_json\":");
    write_escaped_str(&mut out, &msg.payload_json);
    out.push_str("}}]}");
    out
}

fn parse_first_offset(body: &str) -> Option<u64> {
    let idx = body.find("\"offset\"")?;
    let after = body[idx + "\"offset\"".len()..].trim_start();
    let after_colon = after.strip_prefix(':')?.trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kafka::CloudEventHeaders;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn redpanda_broker_publishes_cloudevent_envelope_and_parses_broker_offset() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pandaproxy");
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept http");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if idx == 0 {
                    assert!(req.starts_with("GET /topics HTTP/1.1"));
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"
                } else {
                    assert!(req.starts_with("POST /topics/portico.markets.trades.v1 HTTP/1.1"));
                    assert!(req.contains("application/vnd.kafka.json.v2+json"));
                    assert!(req.contains("\"actor_id\":\"sql-copilot\""));
                    assert!(req.contains("\"delegation_id\":\"del-1\""));
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{\"offsets\":[{\"partition\":0,\"offset\":42}]}"
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cfg = RedpandaConfig::parse_url(&format!("http://127.0.0.1:{port}")).unwrap();
        let broker = RedpandaKafkaBroker::new(cfg);
        broker.ping().expect("GET /topics succeeds");

        let topic = TopicName::parse("portico.markets.trades.v1").unwrap();
        let msg = KafkaMessage {
            topic: topic.clone(),
            key: "T-1".to_owned(),
            payload_json: "{\"symbol\":\"NVDA\"}".to_owned(),
            headers: CloudEventHeaders {
                event_id: "evt-1".to_owned(),
                actor_id: "sql-copilot".to_owned(),
                subject_id: Some("alice".to_owned()),
                delegation_id: Some("del-1".to_owned()),
                schema_version: "1".to_owned(),
                traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
            },
        };
        let offset = broker.publish(msg).expect("publish succeeds");
        assert_eq!(offset, 42);
        let snap = broker.messages_for_topic(&topic);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].headers.event_id, "evt-1");

        let _ = server.join();
    }
}
