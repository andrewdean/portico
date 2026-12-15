//! Standalone headless 24×7 Autonomous Agent Worker (`portico-agent-worker`).
//!
//! Connects to the shared `PostgreSQL` backing store (`DATABASE_URL`), polls
//! due `portico_kernel.agent_mandates`, invokes Anthropic Claude via `portico-agent`,
//! and records W3C-correlated traces into `portico_kernel.agent_runs` and
//! `portico_kernel.agent_spans`. Designed for independent horizontal scaling via KEDA
//! while keeping interactive portal pods fast and isolated.

use std::env;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use portico_agent::{
    AgentEngine, AgentMandateRecord, AgentStore, AutonomousRuntime, LlmToolDefinition,
    MandateExecutorFactory, ToolExecOutcome, ToolExecutor, build_default_provider, now_unix_secs,
};
use portico_core::AgentError;
use portico_kernel::BackendBundle;

struct HeadlessPortalExecutor {
    portal_url: String,
    subject: String,
    delegation_id: String,
    http: reqwest::Client,
}

#[async_trait]
impl ToolExecutor for HeadlessPortalExecutor {
    fn authorized_tools(&self) -> Vec<LlmToolDefinition> {
        vec![
            LlmToolDefinition {
                name: "workflows.list_tasks".to_owned(),
                description: "List open workflow tasks and approvals for the delegating principal."
                    .to_owned(),
                input_schema: serde_json::json!({"type": "object", "properties": {"status": {"type": "string"}}}),
            },
            LlmToolDefinition {
                name: "domains.list_dq_incidents".to_owned(),
                description: "Inspect active Data Quality incidents across authorized domains."
                    .to_owned(),
                input_schema: serde_json::json!({"type": "object", "properties": {}}),
            },
            LlmToolDefinition {
                name: "domains.propose_ai_metadata".to_owned(),
                description: "Generate AI-assisted metadata completeness suggestions for human review."
                    .to_owned(),
                input_schema: serde_json::json!({"type": "object", "properties": {"domain_id": {"type": "string"}}}),
            },
        ]
    }

    fn is_revoked(&self) -> Option<String> {
        None
    }

    fn policy_epoch(&self) -> u64 {
        1
    }

    fn is_mutating_tool(&self, tool_name: &str) -> bool {
        !tool_name.contains("list_") && !tool_name.contains("get_") && !tool_name.contains("search")
    }

    async fn execute_tool(
        &self,
        tool_name: &str,
        arguments: &serde_json::Value,
        has_human_approval: bool,
        trace_id: &str,
    ) -> ToolExecOutcome {
        let endpoint = format!(
            "{}/api/mcp?principal={}",
            self.portal_url.trim_end_matches('/'),
            self.subject
        );
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
                "has_human_approval": has_human_approval,
                "delegation_id": self.delegation_id,
                "trace_id": trace_id,
            }
        });
        let Ok(resp) = self.http.post(&endpoint).json(&body).send().await else {
            return ToolExecOutcome::Error {
                message: format!("failed to reach portal MCP gateway at {endpoint}"),
            };
        };
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            return ToolExecOutcome::Error {
                message: "invalid JSON from portal MCP gateway".to_owned(),
            };
        };
        if let Some(err) = val.get("error") {
            let msg = err
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("MCP tool denied")
                .to_owned();
            if msg.to_ascii_lowercase().contains("human approval") {
                return ToolExecOutcome::HitlRequired {
                    audit_sequence: 0,
                    reason: msg,
                };
            }
            return ToolExecOutcome::Denied {
                audit_sequence: 0,
                code: "ERR_MCP_DENIED".to_owned(),
                reason: msg,
            };
        }
        let structured = val
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .cloned()
            .unwrap_or(val);
        ToolExecOutcome::Allow {
            audit_sequence: 0,
            summary: format!("Headless MCP call '{tool_name}' succeeded"),
            structured_content: structured,
            is_mutating: self.is_mutating_tool(tool_name),
            deep_links: Vec::new(),
            side_effects: Vec::new(),
        }
    }
}

struct HeadlessFactory {
    portal_url: String,
    http: reqwest::Client,
}

impl MandateExecutorFactory for HeadlessFactory {
    fn build_executor(
        &self,
        mandate: &AgentMandateRecord,
    ) -> Result<Box<dyn ToolExecutor>, AgentError> {
        Ok(Box::new(HeadlessPortalExecutor {
            portal_url: self.portal_url.clone(),
            subject: mandate.owner_subject.clone(),
            delegation_id: mandate.delegation_id.clone(),
            http: self.http.clone(),
        }))
    }

    fn build_system_prompt(&self, mandate: &AgentMandateRecord) -> String {
        format!(
            "You are Envoy, a governed 24x7 Portico AI agent acting on behalf of '{}' ({}) under delegation '{}'. Follow strict least-privilege governance and never invent data.",
            mandate.owner_display_name, mandate.owner_subject, mandate.delegation_id
        )
    }
}

#[tokio::main]
async fn main() {
    let portal_url = env::var("PORTICO_PORTAL_URL").unwrap_or_else(|_| "http://127.0.0.1:3040".to_owned());
    let tenant_id = env::var("PORTICO_AGENT_TENANT").unwrap_or_else(|_| "production".to_owned());
    let poll_secs = env::var("PORTICO_AGENT_POLL_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(30);

    let bundle = BackendBundle::from_env().unwrap_or_else(|err| {
        eprintln!("[portico-agent-worker] BackendBundle::from_env fallback ({err}); using in-memory");
        BackendBundle::in_memory()
    });
    let store = Arc::new(AgentStore::with_pg(Arc::clone(&bundle.pg)));
    let provider = build_default_provider();
    let engine = Arc::new(AgentEngine::new(Arc::clone(&provider), Arc::clone(&store)));
    let runtime = AutonomousRuntime::new(engine, Arc::clone(&store));

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("HTTP client");
    let factory = HeadlessFactory { portal_url, http };

    eprintln!(
        "[portico-agent-worker] started (provider={}, pg_driver={}, tenant={}, poll={}s)",
        provider.mode_label(),
        bundle.report.postgres.driver,
        tenant_id,
        poll_secs
    );

    let mut ticker = tokio::time::interval(Duration::from_secs(poll_secs));
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let report = runtime.sweep_due_mandates(&tenant_id, now_unix_secs(), &factory).await;
                if report.runs_triggered > 0 || report.skipped_revoked_or_budget > 0 {
                    eprintln!(
                        "[portico-agent-worker] sweep: evaluated={} triggered={} skipped={}",
                        report.mandates_evaluated,
                        report.runs_triggered,
                        report.skipped_revoked_or_budget
                    );
                }
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[portico-agent-worker] received shutdown signal, exiting cleanly.");
                break;
            }
        }
    }
}
