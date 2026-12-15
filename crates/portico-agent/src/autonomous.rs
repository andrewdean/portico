//! 24×7 Autonomous Runtime: [`MandateScheduler`] (cron/interval sweeps) and
//! [`EventReactor`] (event-driven Outbox/Kafka triggers with cooldown dedup),
//! designed to run either embedded inside `portico-portal` or standalone inside
//! `portico-agent-worker`.

use std::sync::Arc;

use portico_core::{AgentError, AgentMode, BudgetPolicy, DEFAULT_AGENT_ID, MandateStatus};
use serde::{Deserialize, Serialize};

use crate::engine::{AgentEngine, AgentRunRequest, ToolExecutor};
use crate::store::{
    AgentMandateRecord, AgentRunRecord, AgentStore, MandateTriggerDto, now_unix_secs,
};

/// Domain event payload routed into [`EventReactor`] from Outbox, Kafka, or
/// manual simulation controls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainAgentEvent {
    pub event_id: String,
    pub tenant_id: String,
    pub event_type: String,
    pub domain_id: Option<String>,
    pub entity_id: String,
    pub summary: String,
    #[serde(default)]
    pub payload: serde_json::Value,
}

/// Host-provided factory constructing a scoped [`ToolExecutor`] and system prompt
/// for a given standing [`AgentMandateRecord`].
pub trait MandateExecutorFactory: Send + Sync {
    /// Builds a Cedar-scoped OBO [`ToolExecutor`] acting as `envoy` on behalf of
    /// `mandate.owner_subject` under `mandate.delegation_id`.
    fn build_executor(&self, mandate: &AgentMandateRecord) -> Result<Box<dyn ToolExecutor>, AgentError>;

    /// Builds the domain- and role-grounded system prompt for `mandate`.
    fn build_system_prompt(&self, mandate: &AgentMandateRecord) -> String;
}

/// Summary report returned by a scheduler sweep or event dispatch pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AutonomousSweepReport {
    pub mandates_evaluated: usize,
    pub runs_triggered: usize,
    pub skipped_cooldown: usize,
    pub skipped_revoked_or_budget: usize,
    pub run_ids: Vec<String>,
}

/// Unified 24×7 autonomous controller coordinating scheduled and event-driven mandates.
pub struct AutonomousRuntime {
    engine: Arc<AgentEngine>,
    store: Arc<AgentStore>,
}

impl AutonomousRuntime {
    pub fn new(engine: Arc<AgentEngine>, store: Arc<AgentStore>) -> Self {
        Self { engine, store }
    }

    pub fn engine(&self) -> &Arc<AgentEngine> {
        &self.engine
    }

    pub fn store(&self) -> &Arc<AgentStore> {
        &self.store
    }

    /// Executes a single standing mandate immediately (e.g., via `"Run Now"` UI button or cron tick).
    pub async fn run_mandate_now(
        &self,
        mandate_id: &str,
        trigger_source: &str,
        trigger_summary: &str,
        extra_context: Option<&serde_json::Value>,
        factory: &dyn MandateExecutorFactory,
    ) -> Result<AgentRunRecord, AgentError> {
        let mut mandate = self
            .store
            .get_mandate(mandate_id)
            .ok_or_else(|| AgentError::NotFound(format!("mandate '{mandate_id}'")))?;

        if mandate.parsed_status() == MandateStatus::Revoked {
            return Err(AgentError::OboRevoked {
                delegation_id: mandate.delegation_id.clone(),
                reason: "mandate delegation is revoked".to_owned(),
            });
        }

        let executor = factory.build_executor(&mandate)?;
        let system_prompt = factory.build_system_prompt(&mandate);

        let user_prompt = match extra_context {
            Some(ctx) if !ctx.is_null() => format!(
                "Standing 24×7 Mandate: {}\nDomain Scope: {}\nTrigger: {} ({})\nPlaybook Instructions: {}\n\nEvent Context:\n{}",
                mandate.name,
                mandate.domain_scope,
                trigger_source,
                trigger_summary,
                mandate.instructions,
                serde_json::to_string_pretty(ctx).unwrap_or_else(|_| "{}".to_owned()),
            ),
            _ => format!(
                "Standing 24×7 Mandate: {}\nDomain Scope: {}\nTrigger: {} ({})\nPlaybook Instructions: {}",
                mandate.name,
                mandate.domain_scope,
                trigger_source,
                trigger_summary,
                mandate.instructions,
            ),
        };

        let mode = if trigger_source.starts_with("event:") {
            AgentMode::EventTriggered
        } else {
            AgentMode::ScheduledAutonomous
        };

        let budget: BudgetPolicy = mandate.budget.into();
        let req = AgentRunRequest {
            tenant_id: mandate.tenant_id.clone(),
            session_id: None,
            mandate_id: Some(mandate.mandate_id.clone()),
            mandate_name: Some(mandate.name.clone()),
            mode,
            trigger_source: trigger_source.to_owned(),
            trigger_summary: trigger_summary.to_owned(),
            actor_id: format!("agent:{DEFAULT_AGENT_ID}"),
            subject_id: mandate.owner_subject.clone(),
            delegation_id: Some(mandate.delegation_id.clone()),
            autonomy_tier: mandate.parsed_autonomy_tier(),
            model_tier: mandate.parsed_model_tier(),
            budget,
            system_prompt,
            prior_messages: Vec::new(),
            user_prompt,
            has_human_approval: false,
            approved_tool: None,
            approved_args: None,
            tool_choice: None,
        };

        let result = self.engine.run(req, executor.as_ref(), None).await;

        let now = now_unix_secs();
        mandate.last_run_at = now;
        mandate.updated_at = now;
        mandate.total_runs = mandate.total_runs.saturating_add(1);
        if let MandateTriggerDto::CronSchedule { interval_secs, .. } = &mandate.trigger {
            mandate.next_run_at = now.saturating_add((*interval_secs).max(60));
        }

        match &result {
            Err(AgentError::Budget(_)) => {
                MandateStatus::BudgetExhausted
                    .as_str()
                    .clone_into(&mut mandate.status);
            }
            Err(AgentError::OboRevoked { .. }) => {
                MandateStatus::Revoked
                    .as_str()
                    .clone_into(&mut mandate.status);
            }
            _ => {}
        }
        self.store.upsert_mandate(mandate);

        result
    }

    /// Sweeps all active `CronSchedule` mandates whose `next_run_at <= now_secs`.
    pub async fn sweep_due_mandates(
        &self,
        tenant_id: &str,
        now_secs: u64,
        factory: &dyn MandateExecutorFactory,
    ) -> AutonomousSweepReport {
        let mut report = AutonomousSweepReport::default();
        let mandates = self.store.list_mandates(tenant_id, None);
        for m in mandates {
            if m.parsed_status() != MandateStatus::Active {
                continue;
            }
            let MandateTriggerDto::CronSchedule {
                ref schedule_label, ..
            } = m.trigger
            else {
                continue;
            };
            report.mandates_evaluated += 1;
            if m.next_run_at > now_secs {
                continue;
            }
            let summary = format!("Scheduled tick ({schedule_label})");
            match self
                .run_mandate_now(&m.mandate_id, "cron:schedule", &summary, None, factory)
                .await
            {
                Ok(run) => {
                    report.runs_triggered += 1;
                    report.run_ids.push(run.run_id);
                }
                Err(_) => {
                    report.skipped_revoked_or_budget += 1;
                }
            }
        }
        report
    }

    /// Matches an incoming domain event against all active `EventSubscription` mandates
    /// in the same tenant & compatible domain scope, honoring per-entity cooldown dedup.
    pub async fn dispatch_event(
        &self,
        event: &DomainAgentEvent,
        factory: &dyn MandateExecutorFactory,
    ) -> AutonomousSweepReport {
        let mut report = AutonomousSweepReport::default();
        let now = now_unix_secs();
        let mandates = self.store.list_mandates(&event.tenant_id, None);

        for m in mandates {
            if m.parsed_status() != MandateStatus::Active {
                continue;
            }
            let MandateTriggerDto::EventSubscription {
                ref event_types,
                cooldown_secs,
            } = m.trigger
            else {
                continue;
            };
            if !event_types
                .iter()
                .any(|pat| pat == "*" || pat.eq_ignore_ascii_case(&event.event_type))
            {
                continue;
            }
            if let Some(ev_dom) = event.domain_id.as_deref()
                && !domain_scope_matches(&m.domain_scope, ev_dom)
            {
                continue;
            }
            report.mandates_evaluated += 1;

            let dedup_key = format!("{}:{}", event.event_type, event.entity_id);
            if !self
                .store
                .check_and_record_cooldown(&m.mandate_id, &dedup_key, cooldown_secs, now)
            {
                report.skipped_cooldown += 1;
                continue;
            }

            let trigger_src = format!("event:{}", event.event_type);
            let ctx = serde_json::json!({
                "event_id": event.event_id,
                "event_type": event.event_type,
                "domain_id": event.domain_id,
                "entity_id": event.entity_id,
                "summary": event.summary,
                "payload": event.payload,
            });
            match self
                .run_mandate_now(
                    &m.mandate_id,
                    &trigger_src,
                    &event.summary,
                    Some(&ctx),
                    factory,
                )
                .await
            {
                Ok(run) => {
                    report.runs_triggered += 1;
                    report.run_ids.push(run.run_id);
                }
                Err(_) => {
                    report.skipped_revoked_or_budget += 1;
                }
            }
        }
        report
    }
}

fn domain_scope_matches(mandate_scope: &str, event_domain: &str) -> bool {
    let scope = mandate_scope.trim().to_ascii_lowercase();
    if scope.is_empty() || scope == "all" || scope == "enterprise" || scope == "*" {
        return true;
    }
    let ev = event_domain.trim().to_ascii_lowercase();
    scope
        .split([',', ';', '|'])
        .map(str::trim)
        .any(|part| part == ev || ev.starts_with(&format!("{part}/")) || part.starts_with(&format!("{ev}/")))
}
