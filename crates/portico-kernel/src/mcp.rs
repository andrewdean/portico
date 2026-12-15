//! Model Context Protocol (MCP) tool bridge derived directly from `portico-slice.json`
//! manifests, enforcing `AgentPolicy` (`allow_autonomous`, `allow_obo`,
//! `human_approval_actions`), full Typestate `AuthPipeline` (Subject ∩ Agent OBO
//! intersection), live `RevocationStore` checks, and immutable `AuditLedger` recording.

use std::collections::{BTreeMap, BTreeSet};

use portico_core::{
    ActionName, AgentPolicy, AuditDecision, AuditLedger, AuthPipeline, CapError,
    CapabilityManifest, CedarEvaluator, DatasetId, Principal, RevocationStore, RoleName, SliceId,
};

use crate::json_util::write_escaped_str;
use crate::slice::PlatformKernel;

// ---------------------------------------------------------------------------
// MCP Tool ADTs & Call Outcomes
// ---------------------------------------------------------------------------

/// Whether an MCP tool triggers an effectful command (`PorticoCmd`) or a read query (`PorticoQuery`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpToolKind {
    /// Effectful state change (`PorticoCmd`).
    Cmd,
    /// Interrogative read or search (`PorticoQuery`).
    Query,
}

impl McpToolKind {
    /// Returns the lowercase wire label (`"cmd"` or `"query"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cmd => "cmd",
            Self::Query => "query",
        }
    }
}

/// Declarative MCP tool specification derived automatically from a slice's `portico-slice.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolSpec {
    /// Unique MCP tool name (`<slice_id>.<operation>`).
    pub name: String,
    /// Owning vertical slice identifier.
    pub slice_id: SliceId,
    /// Human- and LLM-readable tool description.
    pub description: String,
    /// Cedar action required to discover and invoke this tool.
    pub action: ActionName,
    /// Command vs. Query semantics.
    pub kind: McpToolKind,
    /// Whether AI agents require explicit human-in-the-loop approval before execution.
    pub require_human_approval: bool,
    /// JSON Schema describing expected tool arguments.
    pub input_schema_json: String,
}

/// Request payload for `McpGateway::invoke_tool` / `McpGateway::invoke_tool_with`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpCallRequest {
    /// Name of the MCP tool to invoke (e.g. `access_requests.approve_access`).
    pub tool_name: String,
    /// JSON arguments supplied by the caller/agent.
    pub payload_json: String,
    /// Verified first-order principal (`Human`, `AgentAutonomous`, or `AgentOnBehalfOf`).
    pub principal: Principal,
    /// Cedar roles assigned to the human subject (if applicable).
    pub subject_roles: Vec<RoleName>,
    /// Cedar roles assigned to the acting AI agent (if applicable).
    pub agent_roles: Vec<RoleName>,
    /// Whether an explicit human-in-the-loop approval token was provided for this call.
    pub has_human_approval: bool,
}

/// Typed outcome ADT returned by `McpGateway::invoke_tool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCallResult {
    /// Tool passed every policy, approval, revocation, and audit check and executed cleanly.
    Ok {
        /// Invoked tool name.
        tool_name: String,
        /// Owning slice ID.
        slice_id: SliceId,
        /// JSON response returned by the slice handler.
        response_json: String,
        /// Sequence number of the immutable `AuditRecord` written to `AuditLedger`.
        audit_sequence: u64,
    },
    /// AI agent attempted a `humanApprovalActions` tool without explicit human approval.
    HumanApprovalRequired {
        /// Tool name requiring approval.
        tool_name: String,
        /// Protected Cedar action.
        action: ActionName,
        /// Diagnostic message instructing the agent/client to obtain human approval.
        reason: String,
    },
    /// Denied by slice `AgentPolicy` (`allow_autonomous` / `allow_obo`) or Cedar OBO evaluation.
    Denied {
        /// Machine-readable denial code.
        code: String,
        /// Human-readable denial reason.
        reason: String,
    },
    /// Rejected because the OBO delegation or global Cedar policy epoch was revoked.
    Revoked {
        /// Machine-readable revocation code.
        code: String,
        /// Revocation explanation.
        reason: String,
    },
    /// Tool name does not exist in the derived gateway catalog.
    ToolNotFound {
        /// Unknown tool name.
        tool_name: String,
    },
    /// The underlying vertical slice handler returned an execution error.
    ExecutionFailed {
        /// Invoked tool name.
        tool_name: String,
        /// Handler error message.
        message: String,
    },
}

// ---------------------------------------------------------------------------
// McpGateway
// ---------------------------------------------------------------------------

/// Cedar- and OBO-enforcing MCP tool gateway derived directly from slice manifests.
#[derive(Debug, Clone)]
pub struct McpGateway {
    tools: Vec<McpToolSpec>,
    tool_index: BTreeMap<String, usize>,
    slice_policies: BTreeMap<SliceId, AgentPolicy>,
}

impl McpGateway {
    /// Automatically derives MCP tools from every slice's `portico-slice.json`:
    /// - `widgets[].commands` -> `McpToolKind::Cmd` tools
    /// - `search` -> `McpToolKind::Query` hybrid search tool
    /// - `service` / manifest actions (`human_approval_actions`, `widgets[].require`,
    ///   `navigation.*.require`) -> deduplicated `Cmd` or `Query` service tools
    pub fn from_manifests(manifests: &[CapabilityManifest]) -> Self {
        let mut tools = Vec::new();
        let mut tool_index = BTreeMap::new();
        let mut slice_policies = BTreeMap::new();

        for manifest in manifests {
            let slice_id = &manifest.id;
            let agent_policy = &manifest.security.agent_policy;
            slice_policies.insert(slice_id.clone(), agent_policy.clone());

            let mut covered_actions: BTreeSet<String> = BTreeSet::new();

            // 1. Derive command tools from `widgets[].commands`.
            for widget in &manifest.widgets {
                for cmd_topic in &widget.commands {
                    let verb = cmd_topic
                        .as_str()
                        .rsplit('.')
                        .next()
                        .unwrap_or(cmd_topic.as_str());
                    let tool_name = format!("{}.{verb}", slice_id.as_str());
                    if tool_index.contains_key(&tool_name) {
                        continue;
                    }
                    let action_short = snake_to_pascal(verb);
                    let action = ActionName::parse(format!("Action::{action_short}"))
                        .unwrap_or_else(|_| {
                            ActionName::parse("Action::InvokeCommand").expect("constant action")
                        });
                    let require_human_approval =
                        requires_human_approval(agent_policy, &action);
                    covered_actions.insert(action.short_name().to_owned());

                    let schema = build_command_schema_json(cmd_topic.as_str(), require_human_approval);
                    let spec = McpToolSpec {
                        name: tool_name.clone(),
                        slice_id: slice_id.clone(),
                        description: format!(
                            "Execute command '{}' on slice '{}' (widget '{}')",
                            cmd_topic.as_str(),
                            slice_id.as_str(),
                            widget.id
                        ),
                        action,
                        kind: McpToolKind::Cmd,
                        require_human_approval,
                        input_schema_json: schema,
                    };
                    tool_index.insert(tool_name, tools.len());
                    tools.push(spec);
                }
            }

            // 2. Derive hybrid search query tool from `search`.
            if let Some(search) = &manifest.search {
                let tool_name = format!("{}.search_{}", slice_id.as_str(), search.entity_type);
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    tool_index.entry(tool_name.clone())
                {
                    let require_human_approval =
                        requires_human_approval(agent_policy, &search.acl_action);
                    let facets: Vec<&str> = search.facets.iter().map(|f| f.name.as_str()).collect();
                    let schema = build_search_schema_json(&search.entity_type, &facets);
                    let spec = McpToolSpec {
                        name: tool_name,
                        slice_id: slice_id.clone(),
                        description: format!(
                            "Hybrid search {} ('{}') in slice '{}'",
                            search.display_name,
                            search.entity_type,
                            slice_id.as_str()
                        ),
                        action: search.acl_action.clone(),
                        kind: McpToolKind::Query,
                        require_human_approval,
                        input_schema_json: schema,
                    };
                    entry.insert(tools.len());
                    tools.push(spec);
                }
            }

            // 3. Derive remaining `service` actions declared across humanApprovalActions,
            //    widget requirements, and navigation requirements.
            let service_actions = agent_policy
                .human_approval_actions
                .iter()
                .chain(manifest.widgets.iter().flat_map(|w| w.require.iter()))
                .chain(manifest.navigation.top_nav.iter().flat_map(|n| n.require.iter()))
                .chain(manifest.navigation.side_nav.iter().flat_map(|n| n.require.iter()));

            for action in service_actions {
                if !covered_actions.insert(action.short_name().to_owned()) {
                    continue;
                }
                let op_snake = pascal_to_snake(action.short_name());
                let tool_name = format!("{}.{op_snake}", slice_id.as_str());
                if tool_index.contains_key(&tool_name) {
                    continue;
                }
                let kind = classify_action_kind(action);
                let require_human_approval = requires_human_approval(agent_policy, action);
                let schema = build_service_schema_json(
                    manifest.service.transport.as_str(),
                    action.as_str(),
                    kind,
                    require_human_approval,
                );
                let spec = McpToolSpec {
                    name: tool_name.clone(),
                    slice_id: slice_id.clone(),
                    description: format!(
                        "Invoke {} service action '{}' on slice '{}'",
                        manifest.service.transport.as_str(),
                        action.as_str(),
                        slice_id.as_str()
                    ),
                    action: action.clone(),
                    kind,
                    require_human_approval,
                    input_schema_json: schema,
                };
                tool_index.insert(tool_name, tools.len());
                tools.push(spec);
            }
        }

        Self {
            tools,
            tool_index,
            slice_policies,
        }
    }

    /// Registers an additional [`McpToolSpec`] (e.g., cross-slice domain tools like `ontology.*`)
    /// if a tool with the same name is not already present.
    pub fn register_tool(&mut self, spec: McpToolSpec) {
        if let std::collections::btree_map::Entry::Vacant(entry) =
            self.tool_index.entry(spec.name.clone())
        {
            entry.insert(self.tools.len());
            self.tools.push(spec);
        }
    }

    /// Returns all MCP tools derived from manifests (unfiltered).
    pub fn all_tools(&self) -> &[McpToolSpec] {
        &self.tools
    }

    /// Returns the Cedar-filtered list of MCP tools visible to `principal`, respecting
    /// `RevocationStore` and each slice's `AgentPolicy` (`allow_autonomous` and `allow_obo`).
    pub fn list_tools_for(
        &self,
        principal: &Principal,
        subject_roles: &[RoleName],
        agent_roles: &[RoleName],
        evaluator: &CedarEvaluator,
        revocations: &RevocationStore,
    ) -> Vec<McpToolSpec> {
        let epoch = revocations.current_epoch();
        if revocations
            .check(epoch, principal.delegation_id())
            .is_err()
        {
            return Vec::new();
        }

        self.tools
            .iter()
            .filter(|tool| {
                if !self.agent_policy_allows(&tool.slice_id, principal) {
                    return false;
                }
                let dataset = DatasetId::parse(tool.slice_id.as_str())
                    .expect("SliceId is always a valid DatasetId");
                // Allow discovering tools whose only extra gate is runtime human approval,
                // while still hiding tools denied by role, OBO scope, or unconditional forbid.
                let discovery_approval = tool.require_human_approval || !principal.is_agent();
                evaluator
                    .evaluate(
                        principal,
                        subject_roles,
                        agent_roles,
                        &tool.action,
                        &dataset,
                        &[],
                        discovery_approval,
                    )
                    .allowed
            })
            .cloned()
            .collect()
    }

    /// Invokes an MCP tool through the full `AuthPipeline` (Revocation -> `AgentPolicy` ->
    /// Human Approval guardrail -> Subject ∩ Agent Cedar OBO intersection -> `AuditLedger`)
    /// and dispatches authorized calls directly to `PlatformKernel`.
    pub fn invoke_tool(
        &self,
        request: &McpCallRequest,
        kernel: &PlatformKernel,
    ) -> McpCallResult {
        let evaluator = kernel.cedar_evaluator();
        self.invoke_tool_with(
            request,
            &evaluator,
            kernel.revocations(),
            kernel.audit(),
            |tool, body| {
                let path = format!("/mcp/{}/{}", tool.kind.as_str(), tool.name);
                kernel
                    .dispatch_slice(&tool.slice_id, &path, body)
                    .map_err(|err| err.to_string())
            },
        )
    }

    /// Invokes an MCP tool with explicit security dependencies and a custom dispatch function.
    pub fn invoke_tool_with(
        &self,
        request: &McpCallRequest,
        evaluator: &CedarEvaluator,
        revocations: &RevocationStore,
        audit: &AuditLedger,
        dispatch: impl FnOnce(&McpToolSpec, &str) -> Result<String, String>,
    ) -> McpCallResult {
        let Some(&idx) = self.tool_index.get(&request.tool_name) else {
            return McpCallResult::ToolNotFound {
                tool_name: request.tool_name.clone(),
            };
        };
        let tool = &self.tools[idx];

        // 1. Live revocation check MUST happen first so revoked delegations never execute.
        let current_epoch = revocations.current_epoch();
        if let Err(rev_err) = revocations.check(current_epoch, request.principal.delegation_id()) {
            audit.record_for_principal(
                &request.principal,
                tool.action.clone(),
                tool.name.as_str(),
                AuditDecision::Revoked,
                Vec::new(),
                rev_err.to_string(),
            );
            return McpCallResult::Revoked {
                code: rev_err.code().to_owned(),
                reason: rev_err.to_string(),
            };
        }

        // 2. Enforce slice `AgentPolicy` (`allow_autonomous` and `allow_obo`).
        if let Some(policy) = self.slice_policies.get(&tool.slice_id) {
            match &request.principal {
                Principal::AgentAutonomous { agent_id, .. } if !policy.allow_autonomous => {
                    let reason = format!(
                        "slice '{}' forbids autonomous AI agents (agent '{}')",
                        tool.slice_id.as_str(),
                        agent_id.as_str()
                    );
                    audit.record_for_principal(
                        &request.principal,
                        tool.action.clone(),
                        tool.name.as_str(),
                        AuditDecision::Deny,
                        Vec::new(),
                        &reason,
                    );
                    return McpCallResult::Denied {
                        code: "ERR_AUTONOMOUS_AGENT_FORBIDDEN".to_owned(),
                        reason,
                    };
                }
                Principal::AgentOnBehalfOf { agent_id, .. } if !policy.allow_obo => {
                    let reason = format!(
                        "slice '{}' forbids OBO AI agents (agent '{}')",
                        tool.slice_id.as_str(),
                        agent_id.as_str()
                    );
                    audit.record_for_principal(
                        &request.principal,
                        tool.action.clone(),
                        tool.name.as_str(),
                        AuditDecision::Deny,
                        Vec::new(),
                        &reason,
                    );
                    return McpCallResult::Denied {
                        code: "ERR_OBO_AGENT_FORBIDDEN".to_owned(),
                        reason,
                    };
                }
                _ => {}
            }
        }

        // 3. Enforce `humanApprovalActions` guardrail for AI agents.
        if request.principal.is_agent()
            && tool.require_human_approval
            && !request.has_human_approval
        {
            let reason = format!(
                "tool '{}' requires explicit human-in-the-loop approval for action '{}'",
                tool.name,
                tool.action.as_str()
            );
            audit.record_for_principal(
                &request.principal,
                tool.action.clone(),
                tool.name.as_str(),
                AuditDecision::Deny,
                Vec::new(),
                &reason,
            );
            return McpCallResult::HumanApprovalRequired {
                tool_name: tool.name.clone(),
                action: tool.action.clone(),
                reason,
            };
        }

        // 4. Full Typestate AuthPipeline (Subject ∩ Agent OBO intersection + Cedar + Revocation + Audit).
        let dataset = DatasetId::parse(tool.slice_id.as_str())
            .expect("SliceId is always a valid DatasetId");
        let effective_human_approval = if request.principal.is_agent() {
            request.has_human_approval
        } else {
            true
        };

        let authorized = match AuthPipeline::new()
            .authenticate(
                request.principal.clone(),
                request.subject_roles.clone(),
                request.agent_roles.clone(),
            )
            .evaluate(
                evaluator,
                &tool.action,
                &dataset,
                &[],
                effective_human_approval,
            ) {
            Ok(pipeline) => pipeline,
            Err(cap_err) => {
                audit.record_for_principal(
                    &request.principal,
                    tool.action.clone(),
                    tool.name.as_str(),
                    AuditDecision::Deny,
                    Vec::new(),
                    cap_err.to_string(),
                );
                return McpCallResult::Denied {
                    code: cap_err.code().to_owned(),
                    reason: cap_err.to_string(),
                };
            }
        };

        let capability = match authorized
            .mint_capability::<String>(revocations.clone(), audit.clone())
        {
            Ok(cap) => cap,
            Err(cap_err) => {
                return McpCallResult::Revoked {
                    code: cap_err.code().to_owned(),
                    reason: cap_err.to_string(),
                };
            }
        };

        // 5. Execute capability (checks revocation + appends immutable AuditRecord).
        match capability
            .execute(|_grant| dispatch(tool, &request.payload_json).map_err(CapError::ExecutionFailed))
        {
            Ok(response_json) => {
                let audit_sequence = audit
                    .snapshot()
                    .last()
                    .map_or(0, |rec| rec.sequence);
                McpCallResult::Ok {
                    tool_name: tool.name.clone(),
                    slice_id: tool.slice_id.clone(),
                    response_json,
                    audit_sequence,
                }
            }
            Err(CapError::DelegationRevoked { .. } | CapError::EpochRevoked { .. }) => {
                McpCallResult::Revoked {
                    code: "ERR_REVOKED".to_owned(),
                    reason: "delegation or policy epoch revoked during execution".to_owned(),
                }
            }
            Err(CapError::ExecutionFailed(message)) => McpCallResult::ExecutionFailed {
                tool_name: tool.name.clone(),
                message,
            },
            Err(other) => McpCallResult::Denied {
                code: other.code().to_owned(),
                reason: other.to_string(),
            },
        }
    }

    fn agent_policy_allows(&self, slice_id: &SliceId, principal: &Principal) -> bool {
        let Some(policy) = self.slice_policies.get(slice_id) else {
            return true;
        };
        match principal {
            Principal::Human(_) => true,
            Principal::AgentAutonomous { .. } => policy.allow_autonomous,
            Principal::AgentOnBehalfOf { .. } => policy.allow_obo,
        }
    }
}

fn requires_human_approval(policy: &AgentPolicy, action: &ActionName) -> bool {
    policy
        .human_approval_actions
        .iter()
        .any(|protected| protected.matches_action(action))
}

fn classify_action_kind(action: &ActionName) -> McpToolKind {
    let short = action.short_name();
    let is_query = ["View", "Get", "List", "Query", "Search", "Read", "Describe"]
        .iter()
        .any(|prefix| short.starts_with(prefix));
    if is_query {
        McpToolKind::Query
    } else {
        McpToolKind::Cmd
    }
}

fn snake_to_pascal(s: &str) -> String {
    s.split(['_', '-'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut word = first.to_ascii_uppercase().to_string();
                    word.push_str(chars.as_str());
                    word
                }
                None => String::new(),
            }
        })
        .collect()
}

fn pascal_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (idx, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn build_command_schema_json(cmd_topic: &str, require_human_approval: bool) -> String {
    let mut out = String::from(
        "{\"type\":\"object\",\"properties\":{\"payload\":{\"type\":\"object\"},\"idempotency_key\":{\"type\":\"string\"}",
    );
    if require_human_approval {
        out.push_str(",\"human_approval_token\":{\"type\":\"string\"}");
    }
    out.push_str("},\"required\":[\"payload\"],\"x-portico-command\":");
    write_escaped_str(&mut out, cmd_topic);
    out.push('}');
    out
}

fn build_search_schema_json(entity_type: &str, facets: &[&str]) -> String {
    let mut out = String::from(
        "{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"facets\":{\"type\":\"object\",\"properties\":{",
    );
    for (idx, facet) in facets.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(&mut out, facet);
        out.push_str(":{\"type\":\"string\"}");
    }
    out.push_str("}}},\"required\":[\"query\"],\"x-portico-entity\":");
    write_escaped_str(&mut out, entity_type);
    out.push('}');
    out
}

fn build_service_schema_json(
    transport: &str,
    action: &str,
    kind: McpToolKind,
    require_human_approval: bool,
) -> String {
    let mut out = String::from("{\"type\":\"object\",\"properties\":{\"params\":{\"type\":\"object\"}");
    if require_human_approval {
        out.push_str(",\"human_approval_token\":{\"type\":\"string\"}");
    }
    out.push_str("},\"x-portico-transport\":");
    write_escaped_str(&mut out, transport);
    out.push_str(",\"x-portico-kind\":");
    write_escaped_str(&mut out, kind.as_str());
    out.push_str(",\"x-portico-action\":");
    write_escaped_str(&mut out, action);
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use portico_core::{
        AgentId, BusTopic, DelegationId, KafkaSpec, NavItemSpec, NavigationSpec, PostgresSpec,
        RoutePattern, SearchFacetSpec, SearchFieldSpec, SearchSpec, SecuritySpec, ServiceSpec,
        ServiceTransport, SliceImpl, StorageSpec, TopicName, UserId, ValkeySpec, WidgetRuntime,
        WidgetSizing, WidgetSpec, WidgetTag,
    };

    use crate::slice::{CapabilitySlice, SliceContext, SliceError};

    struct AccessRequestsSlice {
        manifest: CapabilityManifest,
        policies: String,
    }

    impl CapabilitySlice for AccessRequestsSlice {
        fn manifest(&self) -> &CapabilityManifest {
            &self.manifest
        }

        fn cedar_policies(&self) -> &str {
            &self.policies
        }

        fn handle_request(
            &self,
            ctx: &SliceContext,
            path: &str,
            body: &str,
        ) -> Result<String, SliceError> {
            Ok(format!(
                r#"{{"handled_by":"{}","path":"{path}","payload":{body}}}"#,
                ctx.slice_id.as_str()
            ))
        }
    }

    fn canonical_access_requests_manifest() -> CapabilityManifest {
        let slice_id = SliceId::parse("access_requests").unwrap();
        CapabilityManifest {
            schema_version: "1.0".to_owned(),
            id: slice_id.clone(),
            version: "1.2.0".to_owned(),
            implementation: SliceImpl::Roc,
            service: ServiceSpec {
                transport: ServiceTransport::ConnectRpc,
                upstream: Some("http://access-requests-svc.internal:8080".to_owned()),
                mount_path: slice_id.mount_path(),
                health_path: "/healthz".to_owned(),
                route_actions: BTreeMap::new(),
            },
            storage: StorageSpec {
                postgres: Some(PostgresSpec {
                    schema: slice_id.postgres_schema(),
                    migrations_dir: "./migrations".to_owned(),
                    outbox: true,
                }),
                valkey: Some(ValkeySpec {
                    prefix: slice_id.valkey_prefix(),
                    features: vec!["cache".to_owned(), "idempotency".to_owned()],
                }),
            },
            messaging: KafkaSpec::default(),
            security: SecuritySpec {
                cedar_policies: "./policies/access_requests.cedar".to_owned(),
                namespace: "access_requests".to_owned(),
                agent_policy: AgentPolicy {
                    allow_autonomous: false,
                    allow_obo: true,
                    human_approval_actions: vec![
                        ActionName::parse("Action::ApproveAccess").unwrap(),
                        ActionName::parse("Action::Export").unwrap(),
                    ],
                },
            },
            navigation: NavigationSpec {
                top_nav: vec![],
                side_nav: vec![NavItemSpec {
                    group: "Govern".to_owned(),
                    group_order: 20,
                    id: "access-queue".to_owned(),
                    label: "Access Reviews".to_owned(),
                    icon: "shield".to_owned(),
                    path: RoutePattern::parse("/govern/access-requests").unwrap(),
                    order: 15,
                    badge_topic: None,
                    require: vec![ActionName::parse("Action::ViewAccessQueue").unwrap()],
                }],
                routes: vec![],
            },
            widgets: vec![WidgetSpec {
                id: "access-request-card".to_owned(),
                runtime: WidgetRuntime::RocWc,
                tag: WidgetTag::parse("portico-access-request-card").unwrap(),
                entry: "/mfe/access_requests/static/AccessRequestCard.js".to_owned(),
                require: vec![ActionName::parse("Action::ViewAccessQueue").unwrap()],
                sizing: WidgetSizing::default(),
                attrs: vec!["request-id".to_owned()],
                commands: vec![BusTopic::parse("portico.cmd.v1.approve_access").unwrap()],
                events_emitted: vec![],
                events_consumed: vec![],
                persona_affinities: vec![],
            }],
            search: Some(SearchSpec {
                entity_type: "access_request".to_owned(),
                display_name: "Access Requests".to_owned(),
                kafka_topic: TopicName::parse("portico.search.access_requests.v1").unwrap(),
                snapshot_path: "/internal/search/snapshot".to_owned(),
                fields: vec![SearchFieldSpec {
                    name: "title".to_owned(),
                    source: "dataset_name".to_owned(),
                    dense: true,
                    sparse: true,
                    boost: 3.0,
                }],
                facets: vec![SearchFacetSpec {
                    name: "status".to_owned(),
                    facet_type: "keyword".to_owned(),
                    label: "Status".to_owned(),
                }],
                acl_action: ActionName::parse("Action::ViewAccessQueue").unwrap(),
                deep_link_route: RoutePattern::parse("/govern/access-requests/{id}").unwrap(),
                deep_link_widget: None,
                drawer_supported: true,
            }),
        }
    }

    fn build_test_kernel_and_gateway() -> (PlatformKernel, McpGateway) {
        let manifest = canonical_access_requests_manifest();
        let policies = r#"
            @id("allow-governor-actions")
            permit (
                principal in Role::"data_governor",
                action in [Action::"ViewAccessQueue", Action::"ApproveAccess", Action::"Export"],
                resource
            ) when { resource.namespace == "access_requests" };

            @id("forbid-agent-approve-without-hitl")
            forbid (
                principal is Agent,
                action in [Action::"ApproveAccess", Action::"Export"],
                resource
            ) unless { context.has_human_approval == true };
        "#
        .to_owned();

        let mut kernel = PlatformKernel::in_memory();
        kernel
            .register(AccessRequestsSlice {
                manifest: manifest.clone(),
                policies,
            })
            .expect("register slice");

        let gateway = McpGateway::from_manifests(&[manifest]);
        (kernel, gateway)
    }

    #[test]
    fn derives_tools_from_widgets_search_and_service_actions() {
        let (_, gateway) = build_test_kernel_and_gateway();
        let names: Vec<&str> = gateway.all_tools().iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"access_requests.approve_access"));
        assert!(names.contains(&"access_requests.search_access_request"));
        assert!(names.contains(&"access_requests.export"));
        assert!(names.contains(&"access_requests.view_access_queue"));

        let approve = gateway
            .all_tools()
            .iter()
            .find(|t| t.name == "access_requests.approve_access")
            .unwrap();
        assert_eq!(approve.kind, McpToolKind::Cmd);
        assert!(approve.require_human_approval);

        let search = gateway
            .all_tools()
            .iter()
            .find(|t| t.name == "access_requests.search_access_request")
            .unwrap();
        assert_eq!(search.kind, McpToolKind::Query);
        assert!(!search.require_human_approval);
    }

    #[test]
    fn blocks_autonomous_agent_when_allow_autonomous_is_false() {
        let (kernel, gateway) = build_test_kernel_and_gateway();
        let evaluator = kernel.cedar_evaluator();
        let autonomous = Principal::AgentAutonomous {
            agent_id: AgentId::parse("auto-bot").unwrap(),
            owner_team: "ai-ops".to_owned(),
        };
        let roles = vec![RoleName::parse("data_governor").unwrap()];

        // Discovery hides all tools for autonomous agent.
        let visible = gateway.list_tools_for(
            &autonomous,
            &[],
            &roles,
            &evaluator,
            kernel.revocations(),
        );
        assert!(visible.is_empty());

        // Direct invocation is blocked and audited as Deny.
        let result = gateway.invoke_tool(
            &McpCallRequest {
                tool_name: "access_requests.search_access_request".to_owned(),
                payload_json: r#"{"query":"trades"}"#.to_owned(),
                principal: autonomous,
                subject_roles: vec![],
                agent_roles: roles,
                has_human_approval: true,
            },
            &kernel,
        );
        assert!(matches!(
            result,
            McpCallResult::Denied { ref code, .. } if code == "ERR_AUTONOMOUS_AGENT_FORBIDDEN"
        ));
        assert_eq!(kernel.audit().snapshot().len(), 1);
        assert_eq!(kernel.audit().snapshot()[0].decision, AuditDecision::Deny);
    }

    #[test]
    fn enforces_human_approval_obo_intersection_revocation_and_audit() {
        let (kernel, gateway) = build_test_kernel_and_gateway();
        let evaluator = kernel.cedar_evaluator();
        let delegation_id = DelegationId::parse("del-mcp-1").unwrap();

        let obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("copilot-mcp").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: delegation_id.clone(),
            scopes: vec![
                ActionName::parse("Action::ViewAccessQueue").unwrap(),
                ActionName::parse("Action::ApproveAccess").unwrap(),
            ],
        };
        let gov_roles = vec![RoleName::parse("data_governor").unwrap()];

        // OBO agent discovers only scoped tools (Export is outside OBO scopes!).
        let visible = gateway.list_tools_for(
            &obo,
            &gov_roles,
            &gov_roles,
            &evaluator,
            kernel.revocations(),
        );
        let visible_names: Vec<&str> = visible.iter().map(|t| t.name.as_str()).collect();
        assert!(visible_names.contains(&"access_requests.approve_access"));
        assert!(visible_names.contains(&"access_requests.search_access_request"));
        assert!(!visible_names.contains(&"access_requests.export"));

        // 1. OBO agent invoking ApproveAccess WITHOUT human approval -> HumanApprovalRequired!
        let missing_hitl = gateway.invoke_tool(
            &McpCallRequest {
                tool_name: "access_requests.approve_access".to_owned(),
                payload_json: r#"{"request_id":"req-1"}"#.to_owned(),
                principal: obo.clone(),
                subject_roles: gov_roles.clone(),
                agent_roles: gov_roles.clone(),
                has_human_approval: false,
            },
            &kernel,
        );
        assert!(matches!(
            missing_hitl,
            McpCallResult::HumanApprovalRequired { ref tool_name, .. }
            if tool_name == "access_requests.approve_access"
        ));

        // 2. OBO agent invoking ApproveAccess WITH human approval -> Ok + immutable AuditRecord!
        let approved = gateway.invoke_tool(
            &McpCallRequest {
                tool_name: "access_requests.approve_access".to_owned(),
                payload_json: r#"{"request_id":"req-1"}"#.to_owned(),
                principal: obo.clone(),
                subject_roles: gov_roles.clone(),
                agent_roles: gov_roles.clone(),
                has_human_approval: true,
            },
            &kernel,
        );
        match approved {
            McpCallResult::Ok {
                tool_name,
                response_json,
                audit_sequence,
                ..
            } => {
                assert_eq!(tool_name, "access_requests.approve_access");
                assert!(response_json.contains("\"handled_by\":\"access_requests\""));
                assert_eq!(audit_sequence, 2);
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // 3. Revoking the OBO delegation immediately blocks subsequent MCP calls & discovery!
        kernel.revocations().revoke_delegation(delegation_id);
        assert!(gateway
            .list_tools_for(&obo, &gov_roles, &gov_roles, &evaluator, kernel.revocations())
            .is_empty());

        let revoked = gateway.invoke_tool(
            &McpCallRequest {
                tool_name: "access_requests.search_access_request".to_owned(),
                payload_json: r#"{"query":"pending"}"#.to_owned(),
                principal: obo,
                subject_roles: gov_roles.clone(),
                agent_roles: gov_roles,
                has_human_approval: true,
            },
            &kernel,
        );
        assert!(matches!(revoked, McpCallResult::Revoked { .. }));

        // Verify full audit trail: Deny (missing HITL) -> Allow (approved) -> Revoked.
        let decisions: Vec<AuditDecision> = kernel
            .audit()
            .snapshot()
            .iter()
            .map(|r| r.decision)
            .collect();
        assert_eq!(
            decisions,
            vec![
                AuditDecision::Deny,
                AuditDecision::Allow,
                AuditDecision::Revoked,
            ]
        );
    }

    #[test]
    fn enforces_obo_subject_agent_intersection_and_allows_direct_human_execution() {
        let (kernel, gateway) = build_test_kernel_and_gateway();

        // 1. Subject has data_governor, but Agent only has data_consumer -> Subject ∩ Agent denies!
        let under_privileged_obo = Principal::AgentOnBehalfOf {
            agent_id: AgentId::parse("weak-bot").unwrap(),
            subject: UserId::parse("alice").unwrap(),
            delegation_id: DelegationId::parse("del-weak").unwrap(),
            scopes: vec![ActionName::parse("Action::ViewAccessQueue").unwrap()],
        };
        let denied = gateway.invoke_tool(
            &McpCallRequest {
                tool_name: "access_requests.search_access_request".to_owned(),
                payload_json: r#"{"query":"all"}"#.to_owned(),
                principal: under_privileged_obo,
                subject_roles: vec![RoleName::parse("data_governor").unwrap()],
                agent_roles: vec![RoleName::parse("data_consumer").unwrap()],
                has_human_approval: true,
            },
            &kernel,
        );
        assert!(matches!(denied, McpCallResult::Denied { .. }));

        // 2. Direct human governor executes ApproveAccess without needing agent HITL flag.
        let human_ok = gateway.invoke_tool(
            &McpCallRequest {
                tool_name: "access_requests.approve_access".to_owned(),
                payload_json: r#"{"request_id":"req-99"}"#.to_owned(),
                principal: Principal::Human(UserId::parse("alice").unwrap()),
                subject_roles: vec![RoleName::parse("enterprise_data_governor").unwrap()],
                agent_roles: vec![],
                has_human_approval: false,
            },
            &kernel,
        );
        assert!(matches!(human_ok, McpCallResult::Ok { .. }));
        let last_audit = kernel.audit().snapshot().pop().expect("audit recorded");
        assert_eq!(last_audit.principal_kind, "human");
        assert_eq!(last_audit.decision, AuditDecision::Allow);
    }
}
