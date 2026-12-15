//! 3-kind Control-Plane Bus (`PorticoCmd`, `PorticoQuery`, `PorticoEvent`) enforcing
//! strict cardinality, channel isolation, command idempotency, and
//! content-addressed pure query memoization.

use std::collections::BTreeMap;
use std::fmt;

use crate::types::BusTopic;

/// Mashup workspace scoping channel for `PorticoEvent` fan-out.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BusChannel {
    /// Portal-wide global channel (e.g. `role_changed`, `toast`).
    Global,
    /// Named linked-widget group (widgets in the same group coordinate without leaking outside).
    Group(String),
    /// Strictly isolated tile channel (duplicate widgets never cross-talk).
    Isolated(String),
}

impl BusChannel {
    /// Returns true if an event emitted on `self` should be delivered to `subscriber`.
    ///
    /// Channel isolation is strict: `Global` matches `Global`, `Group(a)` matches
    /// `Group(b)` iff `a == b`, and `Isolated(a)` matches `Isolated(b)` iff `a == b`.
    pub fn matches(&self, subscriber: &Self) -> bool {
        match (self, subscriber) {
            (Self::Global, Self::Global) => true,
            (Self::Group(a), Self::Group(b)) | (Self::Isolated(a), Self::Isolated(b)) => a == b,
            _ => false,
        }
    }
}

/// Caching strategy declared on a `PorticoQuery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CachePolicy {
    /// Never cache query results.
    None,
    /// Cache query results for a bounded TTL in seconds.
    TtlSeconds(u64),
    /// Deterministic pure computation cached indefinitely by `(topic, payload_json)`.
    PureContentAddressed,
}

/// Imperative, effectful state-change or navigation message (exactly 1 handler).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PorticoCmd {
    /// Command bus topic (e.g. `portico.cmd.v1.approve_access`).
    pub topic: BusTopic,
    /// Correlation ID propagated across logs and traces.
    pub correlation_id: String,
    /// Optional idempotency key to prevent duplicate side-effect execution.
    pub idempotency_key: Option<String>,
    /// Typed JSON payload.
    pub payload_json: String,
}

/// Interrogative read or remote pure compute request (exactly 1 responder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PorticoQuery {
    /// Query bus topic (e.g. `portico.query.v1.get_dataset`).
    pub topic: BusTopic,
    /// Caching policy for this query.
    pub cache: CachePolicy,
    /// Typed JSON query arguments.
    pub payload_json: String,
}

/// Past-tense immutable fact broadcast to 0..N channel-scoped subscribers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PorticoEvent {
    /// Event bus topic (e.g. `portico.event.v1.ticket_issued`).
    pub topic: BusTopic,
    /// Channel scope controlling which subscribers receive this event.
    pub channel: BusChannel,
    /// Unique event identifier.
    pub event_id: String,
    /// Typed JSON event payload.
    pub payload_json: String,
}

/// Errors enforced by `ControlPlaneBus` cardinality and dispatch semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusError {
    /// Dispatched a `PorticoCmd` to a topic with 0 registered handlers.
    NoCommandHandler {
        /// Unhandled command topic.
        topic: BusTopic,
    },
    /// Attempted to register a second handler for a `PorticoCmd` topic (must be exactly 1).
    DuplicateCommandHandler {
        /// Conflicting command topic.
        topic: BusTopic,
    },
    /// Executed a `PorticoQuery` against a topic with 0 registered responders.
    NoQueryResponder {
        /// Unhandled query topic.
        topic: BusTopic,
    },
    /// Attempted to register a second responder for a `PorticoQuery` topic (must be exactly 1).
    DuplicateQueryResponder {
        /// Conflicting query topic.
        topic: BusTopic,
    },
    /// The registered command handler or query responder returned a domain error.
    HandlerFailed {
        /// Topic whose handler failed.
        topic: BusTopic,
        /// Failure diagnostic returned by the handler.
        message: String,
    },
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCommandHandler { topic } => {
                write!(f, "no command handler registered for '{topic}'")
            }
            Self::DuplicateCommandHandler { topic } => {
                write!(
                    f,
                    "command topic '{topic}' already has a registered handler (cardinality must be exactly 1)"
                )
            }
            Self::NoQueryResponder { topic } => {
                write!(f, "no query responder registered for '{topic}'")
            }
            Self::DuplicateQueryResponder { topic } => {
                write!(
                    f,
                    "query topic '{topic}' already has a registered responder (cardinality must be exactly 1)"
                )
            }
            Self::HandlerFailed { topic, message } => {
                write!(f, "bus handler for '{topic}' failed: {message}")
            }
        }
    }
}

impl std::error::Error for BusError {}

type CmdHandler = Box<dyn Fn(&PorticoCmd) -> Result<String, String> + Send + Sync>;
type QueryResponder = Box<dyn Fn(&PorticoQuery) -> Result<String, String> + Send + Sync>;
type EventListener = Box<dyn Fn(&PorticoEvent) + Send + Sync>;

struct EventSubscription {
    channel: BusChannel,
    listener: EventListener,
}

/// Typed 3-kind Control-Plane Bus enforcing:
/// - **Exactly 1 handler** for `PorticoCmd` (errors on 0 or >1) with optional idempotency deduplication.
/// - **Exactly 1 responder** for `PorticoQuery` with built-in `PureContentAddressed` memo cache.
/// - **0..N channel-scoped fan-out** for `PorticoEvent`.
#[derive(Default)]
pub struct ControlPlaneBus {
    cmd_handlers: BTreeMap<BusTopic, CmdHandler>,
    cmd_idempotency: BTreeMap<(BusTopic, String), String>,
    query_responders: BTreeMap<BusTopic, QueryResponder>,
    pure_query_cache: BTreeMap<(BusTopic, String), String>,
    pure_cache_hits: u64,
    event_subscribers: BTreeMap<BusTopic, Vec<EventSubscription>>,
}

impl fmt::Debug for ControlPlaneBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneBus")
            .field("cmd_handlers", &self.cmd_handlers.len())
            .field("cmd_idempotency", &self.cmd_idempotency.len())
            .field("query_responders", &self.query_responders.len())
            .field("pure_query_cache", &self.pure_query_cache.len())
            .field("pure_cache_hits", &self.pure_cache_hits)
            .field("event_topics", &self.event_subscribers.len())
            .finish()
    }
}

impl ControlPlaneBus {
    /// Creates an empty `ControlPlaneBus`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the sole handler for a `PorticoCmd` topic.
    /// Returns `Err(BusError::DuplicateCommandHandler)` if a handler is already registered.
    pub fn register_command_handler(
        &mut self,
        topic: BusTopic,
        handler: impl Fn(&PorticoCmd) -> Result<String, String> + Send + Sync + 'static,
    ) -> Result<(), BusError> {
        if self.cmd_handlers.contains_key(&topic) {
            return Err(BusError::DuplicateCommandHandler { topic });
        }
        self.cmd_handlers.insert(topic, Box::new(handler));
        Ok(())
    }

    /// Dispatches a `PorticoCmd` to its sole registered handler.
    ///
    /// Returns `Err(BusError::NoCommandHandler)` if 0 handlers are registered.
    /// If `cmd.idempotency_key` is `Some(key)`, replays return the cached result
    /// without re-invoking the effectful handler.
    pub fn dispatch_command(&mut self, cmd: &PorticoCmd) -> Result<String, BusError> {
        if let Some(key) = &cmd.idempotency_key {
            let cache_key = (cmd.topic.clone(), key.clone());
            if let Some(cached) = self.cmd_idempotency.get(&cache_key) {
                return Ok(cached.clone());
            }
        }

        let Some(handler) = self.cmd_handlers.get(&cmd.topic) else {
            return Err(BusError::NoCommandHandler {
                topic: cmd.topic.clone(),
            });
        };

        let result = handler(cmd).map_err(|message| BusError::HandlerFailed {
            topic: cmd.topic.clone(),
            message,
        })?;

        if let Some(key) = &cmd.idempotency_key {
            self.cmd_idempotency
                .insert((cmd.topic.clone(), key.clone()), result.clone());
        }
        Ok(result)
    }

    /// Registers the sole responder for a `PorticoQuery` topic.
    /// Returns `Err(BusError::DuplicateQueryResponder)` if a responder is already registered.
    pub fn register_query_responder(
        &mut self,
        topic: BusTopic,
        responder: impl Fn(&PorticoQuery) -> Result<String, String> + Send + Sync + 'static,
    ) -> Result<(), BusError> {
        if self.query_responders.contains_key(&topic) {
            return Err(BusError::DuplicateQueryResponder { topic });
        }
        self.query_responders.insert(topic, Box::new(responder));
        Ok(())
    }

    /// Executes a `PorticoQuery` against its sole registered responder.
    ///
    /// Queries marked `CachePolicy::PureContentAddressed` are memoized by
    /// `(query.topic, query.payload_json)`.
    pub fn execute_query(&mut self, query: &PorticoQuery) -> Result<String, BusError> {
        if query.cache == CachePolicy::PureContentAddressed {
            let key = (query.topic.clone(), query.payload_json.clone());
            if let Some(hit) = self.pure_query_cache.get(&key) {
                self.pure_cache_hits += 1;
                return Ok(hit.clone());
            }
        }

        let Some(responder) = self.query_responders.get(&query.topic) else {
            return Err(BusError::NoQueryResponder {
                topic: query.topic.clone(),
            });
        };

        let response = responder(query).map_err(|message| BusError::HandlerFailed {
            topic: query.topic.clone(),
            message,
        })?;

        if query.cache == CachePolicy::PureContentAddressed {
            self.pure_query_cache
                .insert((query.topic.clone(), query.payload_json.clone()), response.clone());
        }
        Ok(response)
    }

    /// Returns the number of `PureContentAddressed` query memo cache hits served so far.
    pub fn pure_cache_hits(&self) -> u64 {
        self.pure_cache_hits
    }

    /// Subscribes a listener to a `PorticoEvent` topic on a specific `BusChannel` (0..N subscribers).
    pub fn subscribe_event(
        &mut self,
        topic: BusTopic,
        channel: BusChannel,
        listener: impl Fn(&PorticoEvent) + Send + Sync + 'static,
    ) {
        self.event_subscribers
            .entry(topic)
            .or_default()
            .push(EventSubscription {
                channel,
                listener: Box::new(listener),
            });
    }

    /// Publishes an immutable `PorticoEvent` to all matching channel-scoped subscribers.
    /// Returns the number of subscribers notified (0..N).
    pub fn publish_event(&self, event: &PorticoEvent) -> usize {
        let Some(subs) = self.event_subscribers.get(&event.topic) else {
            return 0;
        };
        subs.iter()
            .filter(|sub| event.channel.matches(&sub.channel))
            .inspect(|sub| (sub.listener)(event))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn command_enforces_single_handler_and_idempotency() {
        let mut bus = ControlPlaneBus::new();
        let topic = BusTopic::parse("portico.cmd.v1.approve_access").unwrap();

        let cmd = PorticoCmd {
            topic: topic.clone(),
            correlation_id: "corr-1".to_owned(),
            idempotency_key: Some("idem-123".to_owned()),
            payload_json: r#"{"request_id":"req-1"}"#.to_owned(),
        };

        // 0 handlers -> error
        assert_eq!(
            bus.dispatch_command(&cmd),
            Err(BusError::NoCommandHandler {
                topic: topic.clone()
            })
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        bus.register_command_handler(topic.clone(), move |c| {
            let n = calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(format!(r#"{{"ok":true,"call":{n},"corr":"{}"}}"#, c.correlation_id))
        })
        .expect("first registration succeeds");

        // >1 handlers -> error
        assert_eq!(
            bus.register_command_handler(topic.clone(), |_| Ok("dup".to_owned())),
            Err(BusError::DuplicateCommandHandler { topic })
        );

        let first = bus.dispatch_command(&cmd).expect("first dispatch succeeds");
        let replay = bus
            .dispatch_command(&cmd)
            .expect("idempotent replay returns cached result");
        assert_eq!(first, replay);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn query_enforces_single_responder_and_pure_content_addressed_cache() {
        let mut bus = ControlPlaneBus::new();
        let topic = BusTopic::parse("portico.query.v1.spread_bps").unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        bus.register_query_responder(topic.clone(), move |q| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(format!("computed:{}", q.payload_json))
        })
        .expect("responder registered");

        assert!(
            bus.register_query_responder(topic.clone(), |_| Ok(String::new()))
                .is_err()
        );

        let query = PorticoQuery {
            topic,
            cache: CachePolicy::PureContentAddressed,
            payload_json: r#"{"bid":100.0,"ask":100.5}"#.to_owned(),
        };

        let r1 = bus.execute_query(&query).unwrap();
        let r2 = bus.execute_query(&query).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(bus.pure_cache_hits(), 1);
    }

    #[test]
    fn event_fans_out_with_strict_channel_isolation() {
        let mut bus = ControlPlaneBus::new();
        let topic = BusTopic::parse("portico.event.v1.symbol_selected").unwrap();

        // 0 subscribers is valid for events
        let ev_global = PorticoEvent {
            topic: topic.clone(),
            channel: BusChannel::Global,
            event_id: "ev-0".to_owned(),
            payload_json: r#"{"symbol":"AAPL"}"#.to_owned(),
        };
        assert_eq!(bus.publish_event(&ev_global), 0);

        let desk_alpha_hits = Arc::new(AtomicUsize::new(0));
        let desk_beta_hits = Arc::new(AtomicUsize::new(0));
        let isolated_hits = Arc::new(AtomicUsize::new(0));

        let alpha_first = Arc::clone(&desk_alpha_hits);
        let alpha_second = Arc::clone(&desk_alpha_hits);
        let beta_sub = Arc::clone(&desk_beta_hits);
        let iso_sub = Arc::clone(&isolated_hits);

        bus.subscribe_event(topic.clone(), BusChannel::Group("desk-a".to_owned()), move |_| {
            alpha_first.fetch_add(1, Ordering::SeqCst);
        });
        bus.subscribe_event(topic.clone(), BusChannel::Group("desk-a".to_owned()), move |_| {
            alpha_second.fetch_add(1, Ordering::SeqCst);
        });
        bus.subscribe_event(topic.clone(), BusChannel::Group("desk-b".to_owned()), move |_| {
            beta_sub.fetch_add(1, Ordering::SeqCst);
        });
        bus.subscribe_event(topic.clone(), BusChannel::Isolated("tile-1".to_owned()), move |_| {
            iso_sub.fetch_add(1, Ordering::SeqCst);
        });

        let ev_group_a = PorticoEvent {
            topic,
            channel: BusChannel::Group("desk-a".to_owned()),
            event_id: "ev-1".to_owned(),
            payload_json: r#"{"symbol":"MSFT"}"#.to_owned(),
        };

        assert_eq!(bus.publish_event(&ev_group_a), 2);
        assert_eq!(desk_alpha_hits.load(Ordering::SeqCst), 2);
        assert_eq!(desk_beta_hits.load(Ordering::SeqCst), 0);
        assert_eq!(isolated_hits.load(Ordering::SeqCst), 0);
    }
}
