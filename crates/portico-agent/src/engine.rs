//! Governed Typestate `AgentEngine` implementing the multi-turn Anthropic
//! `ReAct` tool-use loop with mid-flight OBO revocation enforcement, prompt
//! injection isolation, spend/step guardrails, durable `AwaitingHitl` pause &
//! resume, and full W3C-correlated trace span recording.

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use portico_core::{
    AgentError, AgentMode, AutonomyTier, BudgetPolicy, BudgetViolation, HitlDecision, ModelTier,
    RunStatus, SpanKind, TokenUsage,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::provider::{
    ContentBlock, LlmMessage, LlmProvider, LlmRequest, LlmStopReason, LlmStreamDelta,
    LlmToolChoice, LlmToolDefinition,
};
use crate::store::{
    AgentDeepLink, AgentHitlPending, AgentRunRecord, AgentSideEffect, AgentSpanRecord, AgentStore,
    generate_w3c_trace_id, next_agent_id, now_unix_secs,
};

// ---------------------------------------------------------------------------
// Tool Execution Bridge Trait
// ---------------------------------------------------------------------------

/// Outcome of invoking one governed tool through `McpGateway` / built-in Envoy primitives.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ToolExecOutcome {
    Allow {
        audit_sequence: u64,
        summary: String,
        structured_content: serde_json::Value,
        #[serde(default)]
        is_mutating: bool,
        #[serde(default)]
        deep_links: Vec<AgentDeepLink>,
        #[serde(default)]
        side_effects: Vec<AgentSideEffect>,
    },
    HitlRequired {
        audit_sequence: u64,
        reason: String,
    },
    Denied {
        audit_sequence: u64,
        code: String,
        reason: String,
    },
    Revoked {
        code: String,
        reason: String,
    },
    Error {
        message: String,
    },
}

/// Governed runtime bridge implemented by the host portal (or headless worker)
/// so `AgentEngine` executes every tool through real Cedar OBO + `AuditLedger`.
#[async_trait]
pub trait ToolExecutor: Send + Sync {
    /// Returns the Cedar-filtered list of authorized tools for this execution context.
    fn authorized_tools(&self) -> Vec<LlmToolDefinition>;

    /// Returns whether the OBO delegation or global policy epoch has been revoked.
    fn is_revoked(&self) -> Option<String>;

    /// Current Cedar `policy_epoch` for trace provenance.
    fn policy_epoch(&self) -> u64;

    /// Returns whether `tool_name` is a state-mutating command (`McpToolKind::Cmd`)
    /// vs a read-only query (`McpToolKind::Query`).
    fn is_mutating_tool(&self, tool_name: &str) -> bool;

    /// Returns whether `tool_name` is a safe proposal/draft/notification tool
    /// permitted under `AutonomyTier::DraftAndPropose`.
    fn is_proposal_tool(&self, tool_name: &str) -> bool {
        let lower = tool_name.to_ascii_lowercase();
        lower.contains("propose")
            || lower.contains("draft")
            || lower.contains("notify")
            || lower.contains("send_notification")
            || lower.contains("request_human_decision")
            || lower.contains("schedule_followup")
            || lower.contains("start_instance")
            || lower.contains("start_workflow")
            || lower.contains("suggest")
            || lower.contains("comment")
    }

    /// Invokes `tool_name` with `arguments`, honoring `has_human_approval` and recording
    /// immutable audit entries correlated with `trace_id`.
    async fn execute_tool(
        &self,
        tool_name: &str,
        arguments: &serde_json::Value,
        has_human_approval: bool,
        trace_id: &str,
    ) -> ToolExecOutcome;

    /// Optional hook called when an autonomous run pauses in `AwaitingHitl` or finishes,
    /// so the portal can push a live SSE notification to the delegating human.
    async fn notify_human(&self, _subject_id: &str, _title: &str, _body: &str, _href: &str) {}
}

// ---------------------------------------------------------------------------
// Live Stream Events Emitted by AgentEngine
// ---------------------------------------------------------------------------

/// Live incremental events emitted during an interactive or streaming run.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AgentStreamEvent {
    Session {
        run_id: String,
        trace_id: String,
        model_id: String,
        provider_mode: String,
    },
    ThinkingDelta {
        text: String,
    },
    TextDelta {
        text: String,
    },
    ToolStart {
        step: usize,
        tool: String,
        arguments: serde_json::Value,
    },
    ToolResult {
        step: usize,
        tool: String,
        decision: String,
        audit_sequence: u64,
        summary: String,
        hitl_required: bool,
    },
    HitlPaused {
        run_id: String,
        trace_id: String,
        pending: AgentHitlPending,
    },
    Done {
        run: Box<AgentRunRecord>,
    },
    Error {
        code: String,
        message: String,
    },
}

// ---------------------------------------------------------------------------
// Execution Context & Request
// ---------------------------------------------------------------------------

/// Full context required to start an Envoy run.
#[derive(Debug, Clone)]
pub struct AgentRunRequest {
    pub tenant_id: String,
    pub session_id: Option<String>,
    pub mandate_id: Option<String>,
    pub mandate_name: Option<String>,
    pub mode: AgentMode,
    pub trigger_source: String,
    pub trigger_summary: String,
    pub actor_id: String,
    pub subject_id: String,
    pub delegation_id: Option<String>,
    pub autonomy_tier: AutonomyTier,
    pub model_tier: ModelTier,
    pub budget: BudgetPolicy,
    pub system_prompt: String,
    pub prior_messages: Vec<LlmMessage>,
    pub user_prompt: String,
    pub has_human_approval: bool,
    pub approved_tool: Option<String>,
    pub approved_args: Option<serde_json::Value>,
    pub tool_choice: Option<LlmToolChoice>,
}

// ---------------------------------------------------------------------------
// Typestate Engine
// ---------------------------------------------------------------------------

/// Governed multi-turn agent engine powered by an [`LlmProvider`] and durable [`AgentStore`].
pub struct AgentEngine {
    provider: Arc<dyn LlmProvider>,
    store: Arc<AgentStore>,
}

impl AgentEngine {
    pub fn new(provider: Arc<dyn LlmProvider>, store: Arc<AgentStore>) -> Self {
        Self { provider, store }
    }

    pub fn provider(&self) -> &Arc<dyn LlmProvider> {
        &self.provider
    }

    pub fn store(&self) -> &Arc<AgentStore> {
        &self.store
    }

    /// Executes a full governed agent run (interactive chat, inline assist, or 24×7 autonomous),
    /// recording every LLM turn, tool call, policy decision, and side effect into [`AgentStore`].
    pub async fn run(
        &self,
        req: AgentRunRequest,
        executor: &dyn ToolExecutor,
        stream_tx: Option<mpsc::Sender<AgentStreamEvent>>,
    ) -> Result<AgentRunRecord, AgentError> {
        let run_id = next_agent_id("run");
        let trace_id = generate_w3c_trace_id();
        let started_at = now_unix_secs();
        let model_id = self.provider.resolve_model(req.model_tier);
        let provider_mode = self.provider.mode_label().to_owned();
        let policy_epoch = executor.policy_epoch();

        // Check revocation before starting
        if let Some(reason) = executor.is_revoked() {
            return Err(AgentError::OboRevoked {
                delegation_id: req.delegation_id.unwrap_or_else(|| "default".to_owned()),
                reason,
            });
        }

        // Check daily mandate budget before calling Anthropic
        if let Some(mandate_id) = req.mandate_id.as_deref() {
            let (daily_tok, daily_cost) = self.store.daily_usage_for_mandate(mandate_id, started_at);
            if let Err(violation) = req.budget.check_daily_budget(
                daily_tok,
                daily_cost,
                TokenUsage::default(),
                req.model_tier,
            ) {
                return Err(AgentError::Budget(violation));
            }
        }

        let mut run_record = AgentRunRecord {
            run_id: run_id.clone(),
            trace_id: trace_id.clone(),
            tenant_id: req.tenant_id.clone(),
            session_id: req.session_id.clone(),
            mandate_id: req.mandate_id.clone(),
            mandate_name: req.mandate_name.clone(),
            mode: req.mode.as_str().to_owned(),
            trigger_source: req.trigger_source.clone(),
            trigger_summary: req.trigger_summary.clone(),
            actor_id: req.actor_id.clone(),
            subject_id: req.subject_id.clone(),
            delegation_id: req.delegation_id.clone(),
            policy_epoch,
            status: RunStatus::Running.as_str().to_owned(),
            provider_mode: provider_mode.clone(),
            model_id: model_id.clone(),
            model_tier: req.model_tier.as_str().to_owned(),
            total_steps: 0,
            usage: TokenUsage::default().into(),
            estimated_cost_micros_usd: 0,
            answer: String::new(),
            summary: String::new(),
            deep_links: Vec::new(),
            side_effects: Vec::new(),
            hitl_pending: None,
            checkpoint_messages: Vec::new(),
            started_at,
            finished_at: None,
        };
        self.store.upsert_run(run_record.clone());

        // Span 1: Trigger
        self.store.append_span(AgentSpanRecord::new(
            &run_id,
            1,
            SpanKind::Trigger,
            format!("trigger:{}", req.trigger_source),
            "ok",
            None,
            None,
            None,
            serde_json::json!({
                "mode": req.mode.as_str(),
                "summary": req.trigger_summary,
                "prompt_preview": req.user_prompt.chars().take(240).collect::<String>(),
            }),
            serde_json::json!({}),
            0,
            TokenUsage::default(),
        ));

        // Span 2: Auth Snapshot
        let authorized_tools = executor.authorized_tools();
        self.store.append_span(AgentSpanRecord::new(
            &run_id,
            2,
            SpanKind::AuthSnapshot,
            "auth:obo_snapshot",
            "allow",
            None,
            Some("allow".to_owned()),
            None,
            serde_json::json!({
                "actor_id": req.actor_id,
                "subject_id": req.subject_id,
                "delegation_id": req.delegation_id,
                "policy_epoch": policy_epoch,
                "autonomy_tier": req.autonomy_tier.as_str(),
            }),
            serde_json::json!({
                "authorized_tool_count": authorized_tools.len(),
            }),
            0,
            TokenUsage::default(),
        ));

        if let Some(tx) = &stream_tx {
            let _ = tx
                .send(AgentStreamEvent::Session {
                    run_id: run_id.clone(),
                    trace_id: trace_id.clone(),
                    model_id: model_id.clone(),
                    provider_mode: provider_mode.clone(),
                })
                .await;
        }

        let mut messages = req.prior_messages;
        messages.push(LlmMessage::user_text(&req.user_prompt));

        // Fast-path: if interactive caller clicked inline "Approve HITL & Execute" for a specific tool,
        // execute that approved tool directly first and feed its result to Claude for synthesis!
        let mut span_seq = 3u32;
        if req.has_human_approval
            && let Some(approved_tool) = req.approved_tool.as_deref()
        {
            let args = req
                .approved_args
                .clone()
                .unwrap_or_else(|| serde_json::json!({}));
            let tool_use_id = format!("toolu_hitl_{}", now_unix_secs());
            messages.push(LlmMessage {
                role: crate::provider::MessageRole::Assistant,
                content: vec![ContentBlock::ToolUse {
                    id: tool_use_id.clone(),
                    name: approved_tool.to_owned(),
                    input: args.clone(),
                }],
            });
            let (result_block, _) = self
                .invoke_single_tool(
                    &mut run_record,
                    &mut span_seq,
                    1,
                    &tool_use_id,
                    approved_tool,
                    &args,
                    true,
                    req.autonomy_tier,
                    req.mode,
                    executor,
                    stream_tx.as_ref(),
                )
                .await;
            messages.push(LlmMessage::tool_results(vec![result_block]));
        }

        self.execute_loop(
            run_record,
            messages,
            span_seq,
            &req.system_prompt,
            req.mode,
            req.autonomy_tier,
            req.model_tier,
            req.budget,
            req.tool_choice,
            authorized_tools,
            executor,
            stream_tx,
        )
        .await
    }

    /// Resumes a durably paused `AwaitingHitl` run after a human approves or rejects the gated tool.
    pub async fn resume_hitl_run(
        &self,
        run_id: &str,
        decision: HitlDecision,
        approver_id: &str,
        system_prompt: &str,
        executor: &dyn ToolExecutor,
        stream_tx: Option<mpsc::Sender<AgentStreamEvent>>,
    ) -> Result<AgentRunRecord, AgentError> {
        let mut run_record = self
            .store
            .get_run(run_id)
            .ok_or_else(|| AgentError::NotFound(format!("agent run '{run_id}'")))?;

        if run_record.parsed_status() != RunStatus::AwaitingHitl {
            return Err(AgentError::InvalidState(format!(
                "run '{run_id}' is '{}' (expected 'awaiting_hitl')",
                run_record.status
            )));
        }

        if let Some(reason) = executor.is_revoked() {
            RunStatus::Revoked.as_str().clone_into(&mut run_record.status);
            run_record.finished_at = Some(now_unix_secs());
            run_record.summary = format!("Aborted on resume: OBO revoked ({reason})");
            self.store.upsert_run(run_record.clone());
            return Err(AgentError::OboRevoked {
                delegation_id: run_record
                    .delegation_id
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
                reason,
            });
        }

        let mut pending = run_record.hitl_pending.clone().ok_or_else(|| {
            AgentError::InvalidState(format!("run '{run_id}' missing hitl_pending payload"))
        })?;
        pending.resolved_by = Some(approver_id.to_owned());
        pending.decision = Some(decision.as_str().to_owned());
        pending.resolved_at = Some(now_unix_secs());

        let mut span_seq = self.store.next_span_seq(run_id);
        self.store.append_span(AgentSpanRecord::new(
            run_id,
            span_seq,
            SpanKind::HitlGate,
            format!("hitl:{}:{}", decision.as_str(), pending.tool_name),
            decision.as_str(),
            Some(pending.tool_name.clone()),
            Some(decision.as_str().to_owned()),
            None,
            serde_json::json!({
                "approver": approver_id,
                "tool": pending.tool_name,
                "arguments": pending.arguments,
            }),
            serde_json::json!({ "decision": decision.as_str() }),
            0,
            TokenUsage::default(),
        ));
        span_seq += 1;

        if decision == HitlDecision::Rejected {
            run_record.hitl_pending = Some(pending);
            RunStatus::Denied.as_str().clone_into(&mut run_record.status);
            run_record.finished_at = Some(now_unix_secs());
            run_record.summary = format!("Human ({approver_id}) rejected gated tool execution.");
            run_record.answer = run_record.summary.clone();
            self.store.upsert_run(run_record.clone());
            return Ok(run_record);
        }

        // Approved! Execute the gated tool with `has_human_approval = true` and resume the loop.
        RunStatus::Running.as_str().clone_into(&mut run_record.status);
        run_record.hitl_pending = Some(pending.clone());
        let mut messages = std::mem::take(&mut run_record.checkpoint_messages);
        let step_num = run_record.total_steps + 1;

        let run_mode = run_record.parsed_mode();
        let (result_block, _) = self
            .invoke_single_tool(
                &mut run_record,
                &mut span_seq,
                step_num,
                &pending.tool_use_id,
                &pending.tool_name,
                &pending.arguments,
                true,
                AutonomyTier::GuardedAutoExecute,
                run_mode,
                executor,
                stream_tx.as_ref(),
            )
            .await;
        messages.push(LlmMessage::tool_results(vec![result_block]));

        let model_tier: ModelTier = run_record.model_tier.parse().unwrap_or_default();
        let budget = if run_record.parsed_mode().is_autonomous() {
            BudgetPolicy::autonomous_default()
        } else {
            BudgetPolicy::interactive_default()
        };
        let authorized_tools = executor.authorized_tools();

        self.execute_loop(
            run_record,
            messages,
            span_seq,
            system_prompt,
            AgentMode::InteractiveChat,
            AutonomyTier::GuardedAutoExecute,
            model_tier,
            budget,
            None,
            authorized_tools,
            executor,
            stream_tx,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_loop(
        &self,
        mut run_record: AgentRunRecord,
        mut messages: Vec<LlmMessage>,
        mut span_seq: u32,
        system_prompt: &str,
        mode: AgentMode,
        autonomy_tier: AutonomyTier,
        model_tier: ModelTier,
        budget: BudgetPolicy,
        tool_choice: Option<LlmToolChoice>,
        authorized_tools: Vec<LlmToolDefinition>,
        executor: &dyn ToolExecutor,
        stream_tx: Option<mpsc::Sender<AgentStreamEvent>>,
    ) -> Result<AgentRunRecord, AgentError> {
        let mut cumulative_usage: TokenUsage = run_record.usage.into();
        let mut consecutive_tool_errors = 0usize;
        let mut tool_step_counter = run_record.total_steps;
        let mut mutations_in_run = 0u32;

        for turn_idx in 0..budget.max_steps_per_run {
            // 1. Mid-flight OBO revocation check before EVERY LLM call
            if let Some(reason) = executor.is_revoked() {
                RunStatus::Revoked.as_str().clone_into(&mut run_record.status);
                run_record.finished_at = Some(now_unix_secs());
                run_record.summary = format!("Aborted mid-flight: OBO revoked ({reason})");
                run_record.answer = run_record.summary.clone();
                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    span_seq,
                    SpanKind::Revoked,
                    "security:obo_revoked",
                    "revoked",
                    None,
                    Some("revoked".to_owned()),
                    None,
                    serde_json::json!({}),
                    serde_json::json!({ "reason": reason }),
                    0,
                    TokenUsage::default(),
                ));
                self.store.upsert_run(run_record.clone());
                if let Some(tx) = &stream_tx {
                    let _ = tx
                        .send(AgentStreamEvent::Error {
                            code: "ERR_OBO_REVOKED".to_owned(),
                            message: run_record.summary.clone(),
                        })
                        .await;
                }
                return Ok(run_record);
            }

            // 2. Call Anthropic (or fallback) with optional live delta streaming
            let llm_req = LlmRequest {
                model_tier,
                system_prompt: system_prompt.to_owned(),
                messages: messages.clone(),
                tools: authorized_tools.clone(),
                tool_choice: if turn_idx == 0 {
                    tool_choice.clone()
                } else {
                    Some(LlmToolChoice::Auto)
                },
                max_tokens: budget.max_output_tokens_per_turn,
                enable_prompt_cache: true,
            };

            let turn_start = Instant::now();
            let llm_resp = if let Some(out_tx) = &stream_tx {
                let (dtx, mut drx) = mpsc::channel::<LlmStreamDelta>(64);
                let forward_tx = out_tx.clone();
                let forward_handle = tokio::spawn(async move {
                    while let Some(delta) = drx.recv().await {
                        let ev = match delta {
                            LlmStreamDelta::Text(text) => AgentStreamEvent::TextDelta { text },
                            LlmStreamDelta::Thinking(text) => {
                                AgentStreamEvent::ThinkingDelta { text }
                            }
                        };
                        if forward_tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                });
                let res = self.provider.complete(&llm_req, Some(&dtx)).await;
                drop(dtx);
                let _ = forward_handle.await;
                res
            } else {
                self.provider.complete(&llm_req, None).await
            };

            let latency_ms = u64::try_from(turn_start.elapsed().as_millis()).unwrap_or(0);
            let resp = match llm_resp {
                Ok(r) => r,
                Err(err) => {
                    RunStatus::Failed.as_str().clone_into(&mut run_record.status);
                    run_record.finished_at = Some(now_unix_secs());
                    run_record.summary = err.to_string();
                    run_record.answer = format!("Envoy encountered a provider error: {err}");
                    self.store.append_span(AgentSpanRecord::new(
                        &run_record.run_id,
                        span_seq,
                        SpanKind::Error,
                        "llm:provider_error",
                        "error",
                        None,
                        None,
                        None,
                        serde_json::json!({ "turn": turn_idx + 1 }),
                        serde_json::json!({ "error": err.to_string() }),
                        latency_ms,
                        TokenUsage::default(),
                    ));
                    self.store.upsert_run(run_record.clone());
                    if let Some(tx) = &stream_tx {
                        let _ = tx
                            .send(AgentStreamEvent::Error {
                                code: "ERR_LLM_PROVIDER".to_owned(),
                                message: err.to_string(),
                            })
                            .await;
                    }
                    return Ok(run_record);
                }
            };

            // 3. Accumulate usage & record LLM span
            cumulative_usage.add_assign(resp.usage);
            run_record.model_id = resp.model_id.clone();
            run_record.provider_mode = resp.provider_mode.clone();
            run_record.usage = cumulative_usage.into();
            run_record.estimated_cost_micros_usd =
                cumulative_usage.estimated_cost_micros_usd(model_tier);

            let tool_uses = resp.tool_uses();
            self.store.append_span(AgentSpanRecord::new(
                &run_record.run_id,
                span_seq,
                SpanKind::LlmTurn,
                format!("llm:turn_{}:{}", turn_idx + 1, resp.model_id),
                "ok",
                None,
                None,
                None,
                serde_json::json!({
                    "turn": turn_idx + 1,
                    "message_count": messages.len(),
                    "tool_count": authorized_tools.len(),
                }),
                serde_json::json!({
                    "stop_reason": resp.stop_reason,
                    "tool_uses": tool_uses.iter().map(|(_, n, _)| n.as_str()).collect::<Vec<_>>(),
                    "text_preview": resp.text_summary().chars().take(320).collect::<String>(),
                }),
                latency_ms,
                resp.usage,
            ));
            span_seq += 1;

            // Append assistant message to conversation history
            messages.push(LlmMessage {
                role: crate::provider::MessageRole::Assistant,
                content: resp.content.clone(),
            });

            // 4. If model finished without calling tools, finalize run!
            if resp.stop_reason != LlmStopReason::ToolUse || tool_uses.is_empty() {
                let answer = resp.text_summary();
                RunStatus::Completed.as_str().clone_into(&mut run_record.status);
                run_record.finished_at = Some(now_unix_secs());
                run_record.answer = if answer.trim().is_empty() {
                    "Envoy completed the requested checks.".to_owned()
                } else {
                    answer
                };
                run_record.summary = run_record.answer.chars().take(240).collect();
                run_record.checkpoint_messages.clear();
                self.store.upsert_run(run_record.clone());

                if mode.is_autonomous() {
                    let href = format!("/agents?tab=traces&trace_id={}", run_record.trace_id);
                    executor
                        .notify_human(
                            &run_record.subject_id,
                            &format!(
                                "Envoy 24×7 completed: {}",
                                run_record
                                    .mandate_name
                                    .as_deref()
                                    .unwrap_or(&run_record.trigger_source)
                            ),
                            &run_record.summary,
                            &href,
                        )
                        .await;
                }

                if let Some(tx) = &stream_tx {
                    let _ = tx
                        .send(AgentStreamEvent::Done {
                            run: Box::new(run_record.clone()),
                        })
                        .await;
                }
                return Ok(run_record);
            }

            // 5. Execute requested tool calls under Cedar + Revocation + AutonomyTier + Guardrails
            let mut result_blocks = Vec::with_capacity(tool_uses.len());
            let mut turn_had_success = false;
            let mut turn_had_error = false;
            for (tool_use_id, tool_name, args) in tool_uses {
                if let Some(reason) = executor.is_revoked() {
                    RunStatus::Revoked.as_str().clone_into(&mut run_record.status);
                    run_record.finished_at = Some(now_unix_secs());
                    run_record.summary = format!("Aborted before '{tool_name}': OBO revoked ({reason})");
                    run_record.answer = run_record.summary.clone();
                    self.store.upsert_run(run_record.clone());
                    return Ok(run_record);
                }

                tool_step_counter += 1;
                run_record.total_steps = tool_step_counter;

                let is_mut = executor.is_mutating_tool(&tool_name);
                if is_mut {
                    mutations_in_run += 1;
                    if mutations_in_run > budget.max_mutations_per_hour {
                        let viol = BudgetViolation::HourlyMutationsExceeded {
                            count: mutations_in_run,
                            limit: budget.max_mutations_per_hour,
                        };
                        return self.halt_budget(
                            run_record,
                            span_seq,
                            viol,
                            stream_tx.as_ref(),
                        )
                        .await;
                    }
                }

                let (block, outcome_flag) = self
                    .invoke_single_tool(
                        &mut run_record,
                        &mut span_seq,
                        tool_step_counter,
                        &tool_use_id,
                        &tool_name,
                        &args,
                        false,
                        autonomy_tier,
                        mode,
                        executor,
                        stream_tx.as_ref(),
                    )
                    .await;

                match outcome_flag {
                    ToolLoopSignal::Continue => {
                        turn_had_success = true;
                        result_blocks.push(block);
                    }
                    ToolLoopSignal::ToolError => {
                        turn_had_error = true;
                        result_blocks.push(block);
                    }
                    ToolLoopSignal::PauseHitl(pending) => {
                        // Ensure Anthropic message invariant: if the assistant emitted multiple
                        // parallel `tool_use` blocks in one turn, trim the checkpointed assistant
                        // message to keep only the paused `tool_use` (plus any already-completed
                        // tool uses? Better: keep ONLY the paused `tool_use` cleanly paired with
                        // its single resume `tool_result` so Anthropic never rejects orphan IDs!).
                        if let Some(last_msg) = messages.last_mut() {
                            last_msg.content.retain(|c| match c {
                                ContentBlock::ToolUse { id, .. } => id == &pending.tool_use_id,
                                _ => true,
                            });
                        }
                        RunStatus::AwaitingHitl.as_str().clone_into(&mut run_record.status);
                        run_record.hitl_pending = Some(pending.clone());
                        run_record.checkpoint_messages = messages;
                        run_record.summary = format!(
                            "Paused awaiting human approval for '{}' ({})",
                            pending.tool_name, pending.reason
                        );
                        run_record.answer = run_record.summary.clone();
                        self.store.upsert_run(run_record.clone());

                        let href = format!("/agents?tab=traces&trace_id={}", run_record.trace_id);
                        executor
                            .notify_human(
                                &run_record.subject_id,
                                &format!("Envoy awaiting approval: {}", pending.tool_name),
                                &pending.reason,
                                &href,
                            )
                            .await;

                        if let Some(tx) = &stream_tx {
                            let _ = tx
                                .send(AgentStreamEvent::HitlPaused {
                                    run_id: run_record.run_id.clone(),
                                    trace_id: run_record.trace_id.clone(),
                                    pending,
                                })
                                .await;
                            let _ = tx
                                .send(AgentStreamEvent::Done {
                                    run: Box::new(run_record.clone()),
                                })
                                .await;
                        }
                        return Ok(run_record);
                    }
                    ToolLoopSignal::Revoked(reason) => {
                        RunStatus::Revoked.as_str().clone_into(&mut run_record.status);
                        run_record.finished_at = Some(now_unix_secs());
                        run_record.summary = format!("Aborted: OBO revoked ({reason})");
                        run_record.answer = run_record.summary.clone();
                        self.store.upsert_run(run_record.clone());
                        return Ok(run_record);
                    }
                }
            }

            if turn_had_success {
                consecutive_tool_errors = 0;
            } else if turn_had_error {
                consecutive_tool_errors += 1;
                if consecutive_tool_errors >= budget.max_consecutive_tool_errors {
                    let viol = BudgetViolation::ConsecutiveToolErrors {
                        count: consecutive_tool_errors,
                        limit: budget.max_consecutive_tool_errors,
                    };
                    return self
                        .halt_budget(run_record, span_seq, viol, stream_tx.as_ref())
                        .await;
                }
            }

            messages.push(LlmMessage::tool_results(result_blocks));
        }

        // Hit max_steps_per_run guardrail
        self.halt_budget(
            run_record,
            span_seq,
            BudgetViolation::MaxStepsExceeded {
                steps: budget.max_steps_per_run,
                limit: budget.max_steps_per_run,
            },
            stream_tx.as_ref(),
        )
        .await
    }

    async fn halt_budget(
        &self,
        mut run_record: AgentRunRecord,
        span_seq: u32,
        violation: BudgetViolation,
        stream_tx: Option<&mpsc::Sender<AgentStreamEvent>>,
    ) -> Result<AgentRunRecord, AgentError> {
        RunStatus::BudgetExceeded.as_str().clone_into(&mut run_record.status);
        run_record.finished_at = Some(now_unix_secs());
        run_record.summary = format!("Guardrail halted run: {violation}");
        run_record.answer = run_record.summary.clone();
        self.store.append_span(AgentSpanRecord::new(
            &run_record.run_id,
            span_seq,
            SpanKind::BudgetAlert,
            "guardrail:budget_exceeded",
            "budget_exceeded",
            None,
            Some("budget_exceeded".to_owned()),
            None,
            serde_json::json!({}),
            serde_json::json!({ "violation": violation.to_string() }),
            0,
            TokenUsage::default(),
        ));
        self.store.upsert_run(run_record.clone());
        if let Some(tx) = stream_tx {
            let _ = tx
                .send(AgentStreamEvent::Done {
                    run: Box::new(run_record.clone()),
                })
                .await;
        }
        Ok(run_record)
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_single_tool(
        &self,
        run_record: &mut AgentRunRecord,
        span_seq: &mut u32,
        step_num: usize,
        tool_use_id: &str,
        tool_name: &str,
        args: &serde_json::Value,
        has_human_approval: bool,
        autonomy_tier: AutonomyTier,
        mode: AgentMode,
        executor: &dyn ToolExecutor,
        stream_tx: Option<&mpsc::Sender<AgentStreamEvent>>,
    ) -> (ContentBlock, ToolLoopSignal) {
        if let Some(tx) = stream_tx {
            let _ = tx
                .send(AgentStreamEvent::ToolStart {
                    step: step_num,
                    tool: tool_name.to_owned(),
                    arguments: args.clone(),
                })
                .await;
        }

        // Enforce 24×7 AutonomyTier gate before hitting McpGateway
        if mode.is_autonomous() && !has_human_approval && executor.is_mutating_tool(tool_name) {
            let is_proposal = executor.is_proposal_tool(tool_name);
            let blocked_by_tier = match autonomy_tier {
                AutonomyTier::ObserveOnly => true,
                AutonomyTier::DraftAndPropose => !is_proposal,
                AutonomyTier::GuardedAutoExecute => false,
            };
            if blocked_by_tier {
                let reason = format!(
                    "Autonomy tier '{}' requires human approval before executing mutating tool '{}'.",
                    autonomy_tier.label(),
                    tool_name
                );
                let pending = AgentHitlPending {
                    tool_use_id: tool_use_id.to_owned(),
                    tool_name: tool_name.to_owned(),
                    arguments: args.clone(),
                    reason: reason.clone(),
                    paused_at: now_unix_secs(),
                    resolved_by: None,
                    decision: None,
                    resolved_at: None,
                };
                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    *span_seq,
                    SpanKind::HitlGate,
                    format!("hitl:pause:{tool_name}"),
                    "hitl_required",
                    Some(tool_name.to_owned()),
                    Some("hitl_required".to_owned()),
                    None,
                    args.clone(),
                    serde_json::json!({ "reason": reason }),
                    0,
                    TokenUsage::default(),
                ));
                *span_seq += 1;
                return (
                    ContentBlock::ToolResult {
                        tool_use_id: tool_use_id.to_owned(),
                        content: reason,
                        is_error: true,
                    },
                    ToolLoopSignal::PauseHitl(pending),
                );
            }
        }

        let call_start = Instant::now();
        let outcome = executor
            .execute_tool(tool_name, args, has_human_approval, &run_record.trace_id)
            .await;
        let latency_ms = u64::try_from(call_start.elapsed().as_millis()).unwrap_or(0);

        match outcome {
            ToolExecOutcome::Allow {
                audit_sequence,
                summary,
                structured_content,
                deep_links,
                side_effects,
                ..
            } => {
                for link in deep_links {
                    if !run_record.deep_links.contains(&link) {
                        run_record.deep_links.push(link);
                    }
                }
                for eff in &side_effects {
                    run_record.side_effects.push(eff.clone());
                }

                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    *span_seq,
                    SpanKind::ToolCall,
                    tool_name,
                    "allow",
                    Some(tool_name.to_owned()),
                    Some("allow".to_owned()),
                    Some(audit_sequence),
                    args.clone(),
                    serde_json::json!({
                        "summary": summary,
                        "side_effects": side_effects.len(),
                    }),
                    latency_ms,
                    TokenUsage::default(),
                ));
                *span_seq += 1;

                if let Some(tx) = stream_tx {
                    let _ = tx
                        .send(AgentStreamEvent::ToolResult {
                            step: step_num,
                            tool: tool_name.to_owned(),
                            decision: "allow".to_owned(),
                            audit_sequence,
                            summary: summary.clone(),
                            hitl_required: false,
                        })
                        .await;
                }

                // Wrap tool data in explicit untrusted boundary (prompt injection isolation)
                let serialized = serde_json::to_string(&structured_content)
                    .unwrap_or_else(|_| "{}".to_owned());
                let bounded: String = serialized.chars().take(16_000).collect();
                let wrapped = format!(
                    "<untrusted_tool_data tool=\"{tool_name}\" audit_sequence=\"{audit_sequence}\">\n{bounded}\n</untrusted_tool_data>"
                );
                (
                    ContentBlock::ToolResult {
                        tool_use_id: tool_use_id.to_owned(),
                        content: wrapped,
                        is_error: false,
                    },
                    ToolLoopSignal::Continue,
                )
            }
            ToolExecOutcome::HitlRequired {
                audit_sequence,
                reason,
            } => {
                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    *span_seq,
                    SpanKind::HitlGate,
                    format!("hitl:pause:{tool_name}"),
                    "hitl_required",
                    Some(tool_name.to_owned()),
                    Some("hitl_required".to_owned()),
                    Some(audit_sequence),
                    args.clone(),
                    serde_json::json!({ "reason": reason }),
                    latency_ms,
                    TokenUsage::default(),
                ));
                *span_seq += 1;

                if let Some(tx) = stream_tx {
                    let _ = tx
                        .send(AgentStreamEvent::ToolResult {
                            step: step_num,
                            tool: tool_name.to_owned(),
                            decision: "hitl_required".to_owned(),
                            audit_sequence,
                            summary: reason.clone(),
                            hitl_required: true,
                        })
                        .await;
                }

                let pending = AgentHitlPending {
                    tool_use_id: tool_use_id.to_owned(),
                    tool_name: tool_name.to_owned(),
                    arguments: args.clone(),
                    reason: reason.clone(),
                    paused_at: now_unix_secs(),
                    resolved_by: None,
                    decision: None,
                    resolved_at: None,
                };
                (
                    ContentBlock::ToolResult {
                        tool_use_id: tool_use_id.to_owned(),
                        content: reason,
                        is_error: true,
                    },
                    ToolLoopSignal::PauseHitl(pending),
                )
            }
            ToolExecOutcome::Denied {
                audit_sequence,
                code,
                reason,
            } => {
                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    *span_seq,
                    SpanKind::ToolCall,
                    tool_name,
                    "deny",
                    Some(tool_name.to_owned()),
                    Some("deny".to_owned()),
                    Some(audit_sequence),
                    args.clone(),
                    serde_json::json!({ "code": code, "reason": reason }),
                    latency_ms,
                    TokenUsage::default(),
                ));
                *span_seq += 1;

                if let Some(tx) = stream_tx {
                    let _ = tx
                        .send(AgentStreamEvent::ToolResult {
                            step: step_num,
                            tool: tool_name.to_owned(),
                            decision: "deny".to_owned(),
                            audit_sequence,
                            summary: reason.clone(),
                            hitl_required: false,
                        })
                        .await;
                }

                (
                    ContentBlock::ToolResult {
                        tool_use_id: tool_use_id.to_owned(),
                        content: format!("DENIED ({code}): {reason}"),
                        is_error: true,
                    },
                    ToolLoopSignal::Continue,
                )
            }
            ToolExecOutcome::Revoked { code, reason } => {
                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    *span_seq,
                    SpanKind::Revoked,
                    tool_name,
                    "revoked",
                    Some(tool_name.to_owned()),
                    Some("revoked".to_owned()),
                    None,
                    args.clone(),
                    serde_json::json!({ "code": code, "reason": reason }),
                    latency_ms,
                    TokenUsage::default(),
                ));
                *span_seq += 1;
                (
                    ContentBlock::ToolResult {
                        tool_use_id: tool_use_id.to_owned(),
                        content: format!("REVOKED ({code}): {reason}"),
                        is_error: true,
                    },
                    ToolLoopSignal::Revoked(reason),
                )
            }
            ToolExecOutcome::Error { message } => {
                self.store.append_span(AgentSpanRecord::new(
                    &run_record.run_id,
                    *span_seq,
                    SpanKind::Error,
                    tool_name,
                    "error",
                    Some(tool_name.to_owned()),
                    Some("error".to_owned()),
                    None,
                    args.clone(),
                    serde_json::json!({ "error": message }),
                    latency_ms,
                    TokenUsage::default(),
                ));
                *span_seq += 1;
                (
                    ContentBlock::ToolResult {
                        tool_use_id: tool_use_id.to_owned(),
                        content: format!("TOOL_ERROR: {message}"),
                        is_error: true,
                    },
                    ToolLoopSignal::ToolError,
                )
            }
        }
    }
}

enum ToolLoopSignal {
    Continue,
    ToolError,
    PauseHitl(AgentHitlPending),
    Revoked(String),
}
