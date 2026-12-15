//! `portico-agent` — Governed Rust AI Agent Runtime (**Envoy**) for `Portico`.
//!
//! Provides:
//! - Native async Anthropic Messages API client (`AnthropicClient`) with SSE streaming,
//!   multi-turn `tool_use` / `tool_result`, ephemeral prompt caching, model tier routing,
//!   and zero-config offline fallback (`DeterministicFallbackProvider`).
//! - Governed `AgentEngine` enforcing live OBO revocation, Cedar authorization,
//!   spend/step guardrails, prompt injection boundaries, and durable `AwaitingHitl`
//!   pause & resume.
//! - 24×7 `AutonomousRuntime` (`MandateScheduler` + `EventReactor`) runnable both
//!   embedded inside `portico-portal` and as the standalone headless `portico-agent-worker` binary.
//! - Durable W3C-correlated `AgentStore` (Sessions, Mandates, Runs, and Waterfall Spans)
//!   with seamless `PostgreSQL` + in-memory parity.

pub mod autonomous;
pub mod engine;
pub mod provider;
pub mod store;

pub use autonomous::{
    AutonomousRuntime, AutonomousSweepReport, DomainAgentEvent, MandateExecutorFactory,
};
pub use engine::{AgentEngine, AgentRunRequest, AgentStreamEvent, ToolExecOutcome, ToolExecutor};
pub use provider::{
    ANTHROPIC_API_VERSION, AnthropicClient, AnthropicConfig, AnthropicSseAccumulator, ContentBlock,
    DEFAULT_ANTHROPIC_BASE_URL, DEFAULT_ANTHROPIC_TIMEOUT_SECS, DeterministicFallbackProvider,
    LlmMessage, LlmProvider, LlmRequest, LlmResponse, LlmStopReason, LlmStreamDelta,
    LlmToolChoice, LlmToolDefinition, MessageRole, decode_anthropic_tool_name,
    encode_anthropic_tool_name,
};
pub use store::{
    AgentDeepLink, AgentHitlPending, AgentMandateRecord, AgentRunRecord, AgentSessionRecord,
    AgentSideEffect, AgentSpanRecord, AgentStore, AgentStoreStats, BudgetPolicyDto,
    MandateTriggerDto, RunListFilter, TokenUsageDto, generate_w3c_trace_id, next_agent_id,
    now_unix_secs,
};

use std::sync::Arc;

/// Builds the active [`LlmProvider`] from environment variables: uses live
/// [`AnthropicClient`] when `ANTHROPIC_API_KEY` is configured, otherwise falls
/// back gracefully to [`DeterministicFallbackProvider`].
pub fn build_default_provider() -> Arc<dyn LlmProvider> {
    match AnthropicClient::from_env() {
        Some(Ok(client)) => Arc::new(client),
        Some(Err(err)) => {
            eprintln!("[portico-agent] AnthropicClient init failed ({err}); using deterministic fallback");
            Arc::new(DeterministicFallbackProvider)
        }
        None => Arc::new(DeterministicFallbackProvider),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use portico_core::{
        AgentError, AgentMode, AutonomyTier, BudgetPolicy, HitlDecision, MandateStatus, ModelTier,
        RunStatus, TokenUsage,
    };
    use tokio::sync::mpsc;

    use super::*;

    struct ScriptedProvider {
        step: AtomicUsize,
        tool_to_call: String,
    }

    #[async_trait]
    impl LlmProvider for ScriptedProvider {
        fn mode_label(&self) -> &'static str {
            "anthropic-mock"
        }

        fn resolve_model(&self, tier: ModelTier) -> String {
            tier.default_model_id().to_owned()
        }

        async fn complete(
            &self,
            _req: &LlmRequest,
            _delta_tx: Option<&mpsc::Sender<LlmStreamDelta>>,
        ) -> Result<LlmResponse, AgentError> {
            let n = self.step.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(LlmResponse {
                    model_id: "claude-sonnet-4-6".to_owned(),
                    provider_mode: "anthropic-mock".to_owned(),
                    content: vec![ContentBlock::ToolUse {
                        id: "toolu_scripted_1".to_owned(),
                        name: self.tool_to_call.clone(),
                        input: serde_json::json!({"asset_id": "ig.positions"}),
                    }],
                    stop_reason: LlmStopReason::ToolUse,
                    usage: TokenUsage {
                        input_tokens: 400,
                        output_tokens: 60,
                        cache_read_tokens: 800,
                        cache_write_tokens: 0,
                    },
                })
            } else {
                Ok(LlmResponse {
                    model_id: "claude-sonnet-4-6".to_owned(),
                    provider_mode: "anthropic-mock".to_owned(),
                    content: vec![ContentBlock::Text {
                        text: "Completed governed inspection and executed approved action."
                            .to_owned(),
                    }],
                    stop_reason: LlmStopReason::EndTurn,
                    usage: TokenUsage {
                        input_tokens: 550,
                        output_tokens: 90,
                        cache_read_tokens: 800,
                        cache_write_tokens: 0,
                    },
                })
            }
        }
    }

    struct MockExecutor {
        revoked: Arc<AtomicBool>,
        require_hitl: bool,
    }

    #[async_trait]
    impl ToolExecutor for MockExecutor {
        fn authorized_tools(&self) -> Vec<LlmToolDefinition> {
            vec![LlmToolDefinition {
                name: "markets.export".to_owned(),
                description: "Export dataset".to_owned(),
                input_schema: serde_json::json!({"type": "object"}),
            }]
        }

        fn is_revoked(&self) -> Option<String> {
            self.revoked
                .load(Ordering::SeqCst)
                .then(|| "delegation revoked by owner".to_owned())
        }

        fn policy_epoch(&self) -> u64 {
            7
        }

        fn is_mutating_tool(&self, tool_name: &str) -> bool {
            tool_name == "markets.export"
        }

        async fn execute_tool(
            &self,
            tool_name: &str,
            _arguments: &serde_json::Value,
            has_human_approval: bool,
            _trace_id: &str,
        ) -> ToolExecOutcome {
            if self.require_hitl && !has_human_approval {
                return ToolExecOutcome::HitlRequired {
                    audit_sequence: 101,
                    reason: format!("{tool_name} requires explicit human approval"),
                };
            }
            ToolExecOutcome::Allow {
                audit_sequence: 102,
                summary: format!("Executed {tool_name} cleanly"),
                structured_content: serde_json::json!({"exported_rows": 42}),
                is_mutating: true,
                deep_links: vec![AgentDeepLink {
                    label: "Open Audit".to_owned(),
                    href: "/audit".to_owned(),
                }],
                side_effects: vec![AgentSideEffect {
                    kind: "export".to_owned(),
                    ref_id: "exp-1".to_owned(),
                    label: "Exported 42 rows".to_owned(),
                    href: Some("/markets".to_owned()),
                }],
            }
        }
    }

    #[tokio::test]
    async fn durable_hitl_pause_and_resume_completes_with_full_trace() {
        let store = Arc::new(AgentStore::in_memory());
        let provider = Arc::new(ScriptedProvider {
            step: AtomicUsize::new(0),
            tool_to_call: "markets.export".to_owned(),
        });
        let engine = AgentEngine::new(provider, Arc::clone(&store));
        let revoked = Arc::new(AtomicBool::new(false));
        let exec = MockExecutor {
            revoked: Arc::clone(&revoked),
            require_hitl: true,
        };

        let paused = engine
            .run(
                AgentRunRequest {
                    tenant_id: "production".to_owned(),
                    session_id: None,
                    mandate_id: Some("mandate-alice-watch".to_owned()),
                    mandate_name: Some("Alice Watch".to_owned()),
                    mode: AgentMode::EventTriggered,
                    trigger_source: "event:dq.incident.opened".to_owned(),
                    trigger_summary: "P1 DQ breach on ig.positions".to_owned(),
                    actor_id: "agent:envoy".to_owned(),
                    subject_id: "alice".to_owned(),
                    delegation_id: Some("del-envoy-alice-01".to_owned()),
                    autonomy_tier: AutonomyTier::DraftAndPropose,
                    model_tier: ModelTier::Standard,
                    budget: BudgetPolicy::autonomous_default(),
                    system_prompt: "You are Envoy.".to_owned(),
                    prior_messages: Vec::new(),
                    user_prompt: "Export diagnostics for ig.positions".to_owned(),
                    has_human_approval: false,
                    approved_tool: None,
                    approved_args: None,
                    tool_choice: None,
                },
                &exec,
                None,
            )
            .await
            .expect("run should pause cleanly");

        assert_eq!(paused.parsed_status(), RunStatus::AwaitingHitl);
        assert!(paused.hitl_pending.is_some());
        assert!(!paused.checkpoint_messages.is_empty());

        let resumed = engine
            .resume_hitl_run(
                &paused.run_id,
                HitlDecision::Approved,
                "alice",
                "You are Envoy.",
                &exec,
                None,
            )
            .await
            .expect("resume should complete");

        assert_eq!(resumed.parsed_status(), RunStatus::Completed);
        assert_eq!(resumed.side_effects.len(), 1);
        assert!(resumed.answer.contains("approved action"));

        let trace = store
            .get_trace_by_run_or_trace_id(&resumed.trace_id)
            .expect("trace exists");
        assert!(trace.spans.len() >= 6);
        assert!(trace.spans.iter().any(|s| s.audit_sequence == Some(102)));
    }

    struct SimpleFactory;
    impl MandateExecutorFactory for SimpleFactory {
        fn build_executor(
            &self,
            _m: &AgentMandateRecord,
        ) -> Result<Box<dyn ToolExecutor>, AgentError> {
            Ok(Box::new(MockExecutor {
                revoked: Arc::new(AtomicBool::new(false)),
                require_hitl: false,
            }))
        }
        fn build_system_prompt(&self, _m: &AgentMandateRecord) -> String {
            "You are Envoy 24x7.".to_owned()
        }
    }

    #[tokio::test]
    async fn event_reactor_enforces_cooldown_deduplication() {
        let store = Arc::new(AgentStore::in_memory());
        let provider: Arc<dyn LlmProvider> = Arc::new(DeterministicFallbackProvider);
        let engine = Arc::new(AgentEngine::new(provider, Arc::clone(&store)));
        let runtime = AutonomousRuntime::new(engine, Arc::clone(&store));

        store.upsert_mandate(AgentMandateRecord {
            mandate_id: "mandate-dq-watch".to_owned(),
            tenant_id: "production".to_owned(),
            name: "DQ Incident Watcher".to_owned(),
            description: "Watches IG DQ breaches".to_owned(),
            owner_subject: "alice".to_owned(),
            owner_display_name: "Alice Chen".to_owned(),
            delegation_id: "del-envoy-alice-01".to_owned(),
            domain_scope: "ig".to_owned(),
            trigger: MandateTriggerDto::EventSubscription {
                event_types: vec!["dq.incident.opened".to_owned()],
                cooldown_secs: 600,
            },
            autonomy_tier: AutonomyTier::DraftAndPropose.as_str().to_owned(),
            model_tier: ModelTier::Fast.as_str().to_owned(),
            allowed_tools: vec![],
            budget: BudgetPolicy::autonomous_default().into(),
            instructions: "Inspect DQ incident and summarize.".to_owned(),
            status: MandateStatus::Active.as_str().to_owned(),
            next_run_at: 0,
            last_run_at: 0,
            total_runs: 0,
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
        });

        let ev = DomainAgentEvent {
            event_id: "ev-1".to_owned(),
            tenant_id: "production".to_owned(),
            event_type: "dq.incident.opened".to_owned(),
            domain_id: Some("ig".to_owned()),
            entity_id: "inc-99".to_owned(),
            summary: "Null NAV on ig.positions".to_owned(),
            payload: serde_json::json!({"severity": "critical"}),
        };

        let first = runtime.dispatch_event(&ev, &SimpleFactory).await;
        assert_eq!(first.runs_triggered, 1);
        assert_eq!(first.skipped_cooldown, 0);

        // Immediate duplicate event for same entity is deduplicated by cooldown
        let second = runtime.dispatch_event(&ev, &SimpleFactory).await;
        assert_eq!(second.runs_triggered, 0);
        assert_eq!(second.skipped_cooldown, 1);
    }
}
