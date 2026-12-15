//! Native Rust Anthropic Messages API client (`POST /v1/messages`) with real SSE
//! streaming, native tool use (`tool_use` / `tool_result`), ephemeral prompt caching,
//! model-tier routing, configurable base URL, and an offline deterministic fallback.

use std::env;
use std::time::Duration;

use async_trait::async_trait;
use portico_core::{
    AgentError, DEFAULT_MODEL_DEEP, DEFAULT_MODEL_FAST, DEFAULT_MODEL_STANDARD, ModelTier,
    TokenUsage,
};
use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Anthropic REST API version header required by `/v1/messages`.
pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";

/// Default Anthropic Messages API base URL (overridable via `PORTICO_ANTHROPIC_BASE_URL`).
pub const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";

/// Default HTTP request timeout in seconds for Anthropic calls.
pub const DEFAULT_ANTHROPIC_TIMEOUT_SECS: u64 = 90;

// ---------------------------------------------------------------------------
// Provider-Agnostic Message & Tool ADTs
// ---------------------------------------------------------------------------

/// Role of a message in an Anthropic conversation turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    User,
    Assistant,
}

/// Structured content block inside an LLM conversation message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Thinking {
        thinking: String,
    },
    ToolUse {
        id: String,
        name: String,
        input: serde_json::Value,
    },
    ToolResult {
        tool_use_id: String,
        content: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_error: bool,
    },
}

/// One message in the multi-turn LLM conversation history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmMessage {
    pub role: MessageRole,
    pub content: Vec<ContentBlock>,
}

impl LlmMessage {
    /// Creates a plain-text user message.
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            role: MessageRole::User,
            content: vec![ContentBlock::Text { text: text.into() }],
        }
    }

    /// Creates a plain-text assistant message.
    pub fn assistant_text(text: impl Into<String>) -> Self {
        Self {
            role: MessageRole::Assistant,
            content: vec![ContentBlock::Text { text: text.into() }],
        }
    }

    /// Creates a user message delivering one or more tool execution results.
    pub fn tool_results(results: Vec<ContentBlock>) -> Self {
        Self {
            role: MessageRole::User,
            content: results,
        }
    }
}

/// Tool schema exposed to Claude (derived strictly from Cedar-authorized MCP tools).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

/// Optional tool-choice constraint (e.g., force structured JSON output via a schema tool).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LlmToolChoice {
    Auto,
    Any,
    Tool { name: String },
}

/// Complete request sent to an [`LlmProvider`].
#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub model_tier: ModelTier,
    pub system_prompt: String,
    pub messages: Vec<LlmMessage>,
    pub tools: Vec<LlmToolDefinition>,
    pub tool_choice: Option<LlmToolChoice>,
    pub max_tokens: u32,
    pub enable_prompt_cache: bool,
}

/// Why the model stopped generating for this turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmStopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    StopSequence,
    Other,
}

impl LlmStopReason {
    fn from_anthropic(raw: Option<&str>) -> Self {
        match raw {
            Some("end_turn") => Self::EndTurn,
            Some("tool_use") => Self::ToolUse,
            Some("max_tokens") => Self::MaxTokens,
            Some("stop_sequence") => Self::StopSequence,
            _ => Self::Other,
        }
    }
}

/// Incremental delta emitted while streaming a Claude response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmStreamDelta {
    Text(String),
    Thinking(String),
}

/// Completed response from one LLM turn.
#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub model_id: String,
    pub provider_mode: String,
    pub content: Vec<ContentBlock>,
    pub stop_reason: LlmStopReason,
    pub usage: TokenUsage,
}

impl LlmResponse {
    /// Extracts concatenated visible assistant prose from `ContentBlock::Text` blocks.
    pub fn text_summary(&self) -> String {
        let mut out = String::new();
        for block in &self.content {
            if let ContentBlock::Text { text } = block {
                if !out.is_empty() && !text.is_empty() {
                    out.push('\n');
                }
                out.push_str(text);
            }
        }
        out
    }

    /// Returns all requested `tool_use` blocks in execution order.
    pub fn tool_uses(&self) -> Vec<(String, String, serde_json::Value)> {
        self.content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolUse { id, name, input } => {
                    Some((id.clone(), name.clone(), input.clone()))
                }
                _ => None,
            })
            .collect()
    }
}

/// Pluggable async LLM backend trait (real [`AnthropicClient`] in production,
/// [`DeterministicFallbackProvider`] offline, or mock providers in unit tests).
#[async_trait]
pub trait LlmProvider: Send + Sync {
    /// Machine-readable provider mode tag (e.g., `"anthropic-messages"`, `"deterministic-fallback"`).
    fn mode_label(&self) -> &'static str;

    /// Resolves the concrete model ID that will be used for `tier`.
    fn resolve_model(&self, tier: ModelTier) -> String;

    /// Executes one LLM turn, optionally streaming incremental text/thinking deltas to `delta_tx`.
    async fn complete(
        &self,
        req: &LlmRequest,
        delta_tx: Option<&mpsc::Sender<LlmStreamDelta>>,
    ) -> Result<LlmResponse, AgentError>;
}

// ---------------------------------------------------------------------------
// Anthropic Client Configuration & Implementation
// ---------------------------------------------------------------------------

/// Runtime configuration for [`AnthropicClient`].
#[derive(Debug, Clone)]
pub struct AnthropicConfig {
    pub api_key: String,
    pub base_url: String,
    pub model_standard: String,
    pub model_fast: String,
    pub model_deep: String,
    pub timeout: Duration,
}

impl AnthropicConfig {
    /// Reads configuration from environment variables (`ANTHROPIC_API_KEY`,
    /// `PORTICO_ANTHROPIC_BASE_URL`, `PORTICO_AGENT_MODEL_*`, `PORTICO_AGENT_TIMEOUT_SECS`).
    /// Returns `None` when `ANTHROPIC_API_KEY` is unset or blank.
    pub fn from_env() -> Option<Self> {
        let api_key = env::var("ANTHROPIC_API_KEY")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())?;
        let base_url = env::var("PORTICO_ANTHROPIC_BASE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_ANTHROPIC_BASE_URL.to_owned());
        let model_standard = env::var("PORTICO_AGENT_MODEL_STANDARD")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_MODEL_STANDARD.to_owned());
        let model_fast = env::var("PORTICO_AGENT_MODEL_FAST")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_MODEL_FAST.to_owned());
        let model_deep = env::var("PORTICO_AGENT_MODEL_DEEP")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_MODEL_DEEP.to_owned());
        let timeout_secs = env::var("PORTICO_AGENT_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_ANTHROPIC_TIMEOUT_SECS);
        Some(Self {
            api_key,
            base_url,
            model_standard,
            model_fast,
            model_deep,
            timeout: Duration::from_secs(timeout_secs),
        })
    }

    /// Resolves the Anthropic model ID for a logical [`ModelTier`].
    pub fn model_for(&self, tier: ModelTier) -> &str {
        match tier {
            ModelTier::Fast => &self.model_fast,
            ModelTier::Standard => &self.model_standard,
            ModelTier::Deep => &self.model_deep,
        }
    }
}

/// Native async Anthropic Messages API client supporting streaming SSE, tool use,
/// and ephemeral prompt caching.
pub struct AnthropicClient {
    config: AnthropicConfig,
    http: reqwest::Client,
}

impl AnthropicClient {
    /// Creates a new [`AnthropicClient`] backed by a pooled rustls `reqwest::Client`.
    pub fn new(config: AnthropicConfig) -> Result<Self, AgentError> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| AgentError::Provider(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { config, http })
    }

    /// Builds an [`AnthropicClient`] from environment variables if `ANTHROPIC_API_KEY` is set.
    pub fn from_env() -> Option<Result<Self, AgentError>> {
        AnthropicConfig::from_env().map(Self::new)
    }

    /// Builds the Anthropic Messages JSON body (pure helper, unit-testable without network).
    pub fn build_request_body(&self, req: &LlmRequest, stream: bool) -> serde_json::Value {
        let model = self.config.model_for(req.model_tier);
        let system_blocks = if req.enable_prompt_cache {
            serde_json::json!([{
                "type": "text",
                "text": req.system_prompt,
                "cache_control": { "type": "ephemeral" }
            }])
        } else {
            serde_json::json!([{
                "type": "text",
                "text": req.system_prompt
            }])
        };

        let mut tools_json: Vec<serde_json::Value> = req
            .tools
            .iter()
            .map(|t| {
                // Anthropic tool names must match ^[a-zA-Z0-9_-]{1,128}$; map '.' -> '__' cleanly.
                serde_json::json!({
                    "name": encode_anthropic_tool_name(&t.name),
                    "description": t.description,
                    "input_schema": normalize_tool_schema(&t.input_schema),
                })
            })
            .collect();

        // Mark the last tool with an ephemeral cache breakpoint when prompt caching is enabled.
        if req.enable_prompt_cache
            && let Some(last) = tools_json.last_mut()
            && let Some(obj) = last.as_object_mut()
        {
            obj.insert(
                "cache_control".to_owned(),
                serde_json::json!({ "type": "ephemeral" }),
            );
        }

        let messages_json: Vec<serde_json::Value> = req
            .messages
            .iter()
            .map(|msg| {
                let blocks: Vec<serde_json::Value> = msg
                    .content
                    .iter()
                    .map(|b| match b {
                        ContentBlock::Text { text } => serde_json::json!({
                            "type": "text",
                            "text": text,
                        }),
                        ContentBlock::Thinking { thinking } => serde_json::json!({
                            "type": "thinking",
                            "thinking": thinking,
                        }),
                        ContentBlock::ToolUse { id, name, input } => serde_json::json!({
                            "type": "tool_use",
                            "id": id,
                            "name": encode_anthropic_tool_name(name),
                            "input": input,
                        }),
                        ContentBlock::ToolResult {
                            tool_use_id,
                            content,
                            is_error,
                        } => {
                            let mut obj = serde_json::json!({
                                "type": "tool_result",
                                "tool_use_id": tool_use_id,
                                "content": content,
                            });
                            if *is_error
                                && let Some(m) = obj.as_object_mut()
                            {
                                m.insert("is_error".to_owned(), serde_json::Value::Bool(true));
                            }
                            obj
                        }
                    })
                    .collect();
                serde_json::json!({
                    "role": msg.role,
                    "content": blocks,
                })
            })
            .collect();

        let mut body = serde_json::json!({
            "model": model,
            "max_tokens": req.max_tokens.max(128),
            "system": system_blocks,
            "messages": messages_json,
            "stream": stream,
        });

        if !tools_json.is_empty()
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("tools".to_owned(), serde_json::Value::Array(tools_json));
            if let Some(choice) = &req.tool_choice {
                let choice_val = match choice {
                    LlmToolChoice::Auto => serde_json::json!({ "type": "auto" }),
                    LlmToolChoice::Any => serde_json::json!({ "type": "any" }),
                    LlmToolChoice::Tool { name } => serde_json::json!({
                        "type": "tool",
                        "name": encode_anthropic_tool_name(name),
                    }),
                };
                obj.insert("tool_choice".to_owned(), choice_val);
            }
        }

        body
    }
}

/// Encodes dotted MCP tool names (`data_catalog.search_asset`) into Anthropic-valid
/// tool names (`data_catalog__search_asset`), matching `^[a-zA-Z0-9_-]{1,128}$`.
pub fn encode_anthropic_tool_name(mcp_name: &str) -> String {
    let encoded: String = mcp_name
        .chars()
        .flat_map(|ch| match ch {
            '.' => vec!['_', '_'],
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' => vec![c],
            _ => vec!['_'],
        })
        .collect();
    encoded.chars().take(128).collect()
}

/// Decodes an Anthropic-safe tool name (`data_catalog__search_asset`) back into
/// the canonical dotted MCP tool name (`data_catalog.search_asset`) using the authorized tool list.
pub fn decode_anthropic_tool_name(encoded: &str, authorized_tools: &[LlmToolDefinition]) -> String {
    if let Some(found) = authorized_tools
        .iter()
        .find(|t| encode_anthropic_tool_name(&t.name) == encoded || t.name == encoded)
    {
        return found.name.clone();
    }
    encoded.replace("__", ".")
}

fn normalize_tool_schema(schema: &serde_json::Value) -> serde_json::Value {
    if schema.is_object() && schema.get("type").is_some() {
        schema.clone()
    } else {
        serde_json::json!({
            "type": "object",
            "properties": {},
            "additionalProperties": true
        })
    }
}

/// Stateful accumulator for parsing Anthropic Messages SSE streams.
#[derive(Debug, Default)]
pub struct AnthropicSseAccumulator {
    pub model_id: String,
    pub stop_reason: Option<String>,
    pub usage: TokenUsage,
    blocks: Vec<AccumulatingBlock>,
}

#[derive(Debug)]
enum AccumulatingBlock {
    Text(String),
    Thinking(String),
    ToolUse {
        id: String,
        name: String,
        input_json: String,
    },
}

impl AnthropicSseAccumulator {
    /// Applies one parsed SSE JSON payload and returns an optional live text/thinking delta.
    pub fn apply_event(&mut self, event_json: &serde_json::Value) -> Option<LlmStreamDelta> {
        let ev_type = event_json.get("type").and_then(serde_json::Value::as_str)?;
        match ev_type {
            "message_start" => {
                if let Some(msg) = event_json.get("message") {
                    if let Some(m) = msg.get("model").and_then(serde_json::Value::as_str) {
                        m.clone_into(&mut self.model_id);
                    }
                    if let Some(u) = msg.get("usage") {
                        self.usage.input_tokens = self.usage.input_tokens.saturating_add(
                            u.get("input_tokens")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0),
                        );
                        self.usage.cache_read_tokens = self.usage.cache_read_tokens.saturating_add(
                            u.get("cache_read_input_tokens")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0),
                        );
                        self.usage.cache_write_tokens =
                            self.usage.cache_write_tokens.saturating_add(
                                u.get("cache_creation_input_tokens")
                                    .and_then(serde_json::Value::as_u64)
                                    .unwrap_or(0),
                            );
                    }
                }
                None
            }
            "content_block_start" => {
                let block = event_json.get("content_block")?;
                let btype = block.get("type").and_then(serde_json::Value::as_str)?;
                match btype {
                    "text" => {
                        let initial = block
                            .get("text")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        self.blocks.push(AccumulatingBlock::Text(initial.clone()));
                        (!initial.is_empty()).then_some(LlmStreamDelta::Text(initial))
                    }
                    "thinking" => {
                        let initial = block
                            .get("thinking")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        self.blocks
                            .push(AccumulatingBlock::Thinking(initial.clone()));
                        (!initial.is_empty()).then_some(LlmStreamDelta::Thinking(initial))
                    }
                    "tool_use" => {
                        let id = block
                            .get("id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("toolu_unknown")
                            .to_owned();
                        let name = block
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        self.blocks.push(AccumulatingBlock::ToolUse {
                            id,
                            name,
                            input_json: String::new(),
                        });
                        None
                    }
                    _ => None,
                }
            }
            "content_block_delta" => {
                let idx = event_json
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or_else(|| self.blocks.len().saturating_sub(1));
                let delta = event_json.get("delta")?;
                let dtype = delta.get("type").and_then(serde_json::Value::as_str)?;
                match (self.blocks.get_mut(idx), dtype) {
                    (Some(AccumulatingBlock::Text(buf)), "text_delta") => {
                        let chunk = delta
                            .get("text")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default();
                        buf.push_str(chunk);
                        (!chunk.is_empty()).then(|| LlmStreamDelta::Text(chunk.to_owned()))
                    }
                    (Some(AccumulatingBlock::Thinking(buf)), "thinking_delta") => {
                        let chunk = delta
                            .get("thinking")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default();
                        buf.push_str(chunk);
                        (!chunk.is_empty()).then(|| LlmStreamDelta::Thinking(chunk.to_owned()))
                    }
                    (Some(AccumulatingBlock::ToolUse { input_json, .. }), "input_json_delta") => {
                        if let Some(partial) =
                            delta.get("partial_json").and_then(serde_json::Value::as_str)
                        {
                            input_json.push_str(partial);
                        }
                        None
                    }
                    _ => None,
                }
            }
            "message_delta" => {
                if let Some(delta) = event_json.get("delta")
                    && let Some(sr) = delta.get("stop_reason").and_then(serde_json::Value::as_str)
                {
                    self.stop_reason = Some(sr.to_owned());
                }
                if let Some(u) = event_json.get("usage")
                    && let Some(out) = u.get("output_tokens").and_then(serde_json::Value::as_u64)
                {
                    self.usage.output_tokens = self.usage.output_tokens.max(out);
                }
                None
            }
            _ => None,
        }
    }

    /// Finalizes accumulated SSE blocks into an [`LlmResponse`].
    pub fn finish(
        self,
        fallback_model: &str,
        authorized_tools: &[LlmToolDefinition],
    ) -> LlmResponse {
        let content = self
            .blocks
            .into_iter()
            .map(|b| match b {
                AccumulatingBlock::Text(text) => ContentBlock::Text { text },
                AccumulatingBlock::Thinking(thinking) => ContentBlock::Thinking { thinking },
                AccumulatingBlock::ToolUse {
                    id,
                    name,
                    input_json,
                } => {
                    let parsed = if input_json.trim().is_empty() {
                        serde_json::json!({})
                    } else {
                        serde_json::from_str(&input_json).unwrap_or_else(|_| serde_json::json!({}))
                    };
                    ContentBlock::ToolUse {
                        id,
                        name: decode_anthropic_tool_name(&name, authorized_tools),
                        input: parsed,
                    }
                }
            })
            .collect();

        LlmResponse {
            model_id: if self.model_id.is_empty() {
                fallback_model.to_owned()
            } else {
                self.model_id
            },
            provider_mode: "anthropic-messages".to_owned(),
            content,
            stop_reason: LlmStopReason::from_anthropic(self.stop_reason.as_deref()),
            usage: self.usage,
        }
    }
}

#[async_trait]
impl LlmProvider for AnthropicClient {
    fn mode_label(&self) -> &'static str {
        "anthropic-messages"
    }

    fn resolve_model(&self, tier: ModelTier) -> String {
        self.config.model_for(tier).to_owned()
    }

    async fn complete(
        &self,
        req: &LlmRequest,
        delta_tx: Option<&mpsc::Sender<LlmStreamDelta>>,
    ) -> Result<LlmResponse, AgentError> {
        let url = format!("{}/v1/messages", self.config.base_url);
        let stream_mode = delta_tx.is_some();
        let body = self.build_request_body(req, stream_mode);

        let resp = self
            .http
            .post(&url)
            .header("x-api-key", &self.config.api_key)
            .header("anthropic-version", ANTHROPIC_API_VERSION)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentError::Provider(format!("Anthropic request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            let snippet: String = err_body.chars().take(400).collect();
            return Err(AgentError::Provider(format!(
                "Anthropic API returned HTTP {status}: {snippet}"
            )));
        }

        let fallback_model = self.config.model_for(req.model_tier);
        if !stream_mode {
            let root: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| AgentError::Provider(format!("invalid Anthropic JSON: {e}")))?;
            return Ok(parse_non_streaming_response(
                &root,
                fallback_model,
                &req.tools,
            ));
        }

        // Incremental SSE stream decoding
        let mut acc = AnthropicSseAccumulator::default();
        let mut byte_stream = resp.bytes_stream();
        let mut sse_buf = String::new();

        while let Some(chunk_res) = byte_stream.next().await {
            let bytes = chunk_res
                .map_err(|e| AgentError::Provider(format!("Anthropic SSE stream error: {e}")))?;
            let text = String::from_utf8_lossy(&bytes);
            sse_buf.push_str(&text);

            // Split complete SSE frames separated by blank lines (`\n\n` or `\r\n\r\n`).
            let normalized = sse_buf.replace("\r\n", "\n");
            let mut parts: Vec<&str> = normalized.split("\n\n").collect();
            let remainder = parts.pop().unwrap_or_default().to_owned();
            for frame in parts {
                let data_lines: Vec<&str> = frame
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:").map(str::trim))
                    .collect();
                if data_lines.is_empty() {
                    continue;
                }
                let joined = data_lines.join("\n");
                if joined == "[DONE]" {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&joined) {
                    if val.get("type").and_then(serde_json::Value::as_str) == Some("error") {
                        let msg = val
                            .get("error")
                            .and_then(|e| e.get("message"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("Anthropic streaming error");
                        return Err(AgentError::Provider(msg.to_owned()));
                    }
                    if let Some(delta) = acc.apply_event(&val)
                        && let Some(tx) = delta_tx
                    {
                        let _ = tx.send(delta).await;
                    }
                }
            }
            sse_buf = remainder;
        }

        Ok(acc.finish(fallback_model, &req.tools))
    }
}

fn parse_non_streaming_response(
    root: &serde_json::Value,
    fallback_model: &str,
    authorized_tools: &[LlmToolDefinition],
) -> LlmResponse {
    let model_id = root
        .get("model")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(fallback_model)
        .to_owned();
    let stop_reason =
        LlmStopReason::from_anthropic(root.get("stop_reason").and_then(serde_json::Value::as_str));
    let usage_obj = root.get("usage");
    let usage = TokenUsage {
        input_tokens: usage_obj
            .and_then(|u| u.get("input_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        output_tokens: usage_obj
            .and_then(|u| u.get("output_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        cache_read_tokens: usage_obj
            .and_then(|u| u.get("cache_read_input_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        cache_write_tokens: usage_obj
            .and_then(|u| u.get("cache_creation_input_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    };

    let content = root
        .get("content")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let kind = item.get("type").and_then(serde_json::Value::as_str)?;
                    match kind {
                        "text" => Some(ContentBlock::Text {
                            text: item
                                .get("text")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                        }),
                        "thinking" => Some(ContentBlock::Thinking {
                            thinking: item
                                .get("thinking")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                        }),
                        "tool_use" => Some(ContentBlock::ToolUse {
                            id: item
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("toolu_1")
                                .to_owned(),
                            name: decode_anthropic_tool_name(
                                item.get("name")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or_default(),
                                authorized_tools,
                            ),
                            input: item
                                .get("input")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!({})),
                        }),
                        _ => None,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    LlmResponse {
        model_id,
        provider_mode: "anthropic-messages".to_owned(),
        content,
        stop_reason,
        usage,
    }
}

// ---------------------------------------------------------------------------
// Deterministic Offline Fallback Provider (Zero-Config / CI / Air-Gapped Dev)
// ---------------------------------------------------------------------------

/// Offline deterministic provider used automatically when `ANTHROPIC_API_KEY` is unset.
/// Plans governed tool calls from the user's message & authorized tools on turn 1,
/// then synthesizes a clear grounded answer from returned tool results on turn 2.
#[derive(Debug, Default)]
pub struct DeterministicFallbackProvider;

impl DeterministicFallbackProvider {
    fn pick_fallback_tool(
        prompt: &str,
        tools: &[LlmToolDefinition],
    ) -> Option<(String, serde_json::Value)> {
        let lower = prompt.to_ascii_lowercase();
        let has = |name: &str| tools.iter().any(|t| t.name == name);

        if (lower.contains("workflow") || lower.contains("task") || lower.contains("approval"))
            && has("workflows.list_tasks")
        {
            return Some((
                "workflows.list_tasks".to_owned(),
                serde_json::json!({ "status": "open" }),
            ));
        }
        if (lower.contains("quality") || lower.contains("incident") || lower.contains("dq"))
            && has("domains.list_dq_incidents")
        {
            return Some(("domains.list_dq_incidents".to_owned(), serde_json::json!({})));
        }
        if (lower.contains("metadata") || lower.contains("linter") || lower.contains("draft"))
            && has("domains.propose_ai_metadata")
        {
            return Some((
                "domains.propose_ai_metadata".to_owned(),
                serde_json::json!({}),
            ));
        }
        if (lower.contains("glossary") || lower.contains("term") || lower.contains("definition"))
            && has("domains.search_glossary")
        {
            return Some((
                "domains.search_glossary".to_owned(),
                serde_json::json!({ "query": prompt }),
            ));
        }
        if (lower.contains("compliance") || lower.contains("waiver") || lower.contains("scorecard"))
            && has("domains.get_compliance_scorecard")
        {
            return Some((
                "domains.get_compliance_scorecard".to_owned(),
                serde_json::json!({}),
            ));
        }
        if (lower.contains("demand") || lower.contains("commitment") || lower.contains("priority"))
            && has("domains.list_demand")
        {
            return Some(("domains.list_demand".to_owned(), serde_json::json!({})));
        }
        if (lower.contains("semantic") || lower.contains("metric") || lower.contains("aum"))
            && has("semantic_layer.resolve_metric")
        {
            return Some((
                "semantic_layer.resolve_metric".to_owned(),
                serde_json::json!({ "term": "AUM" }),
            ));
        }
        if lower.contains("export") && has("markets.export") {
            return Some((
                "markets.export".to_owned(),
                serde_json::json!({ "format": "csv", "limit": 10 }),
            ));
        }
        if has("search_hub.search") {
            return Some((
                "search_hub.search".to_owned(),
                serde_json::json!({ "q": prompt, "limit": 5 }),
            ));
        }
        if has("data_catalog.search_asset") {
            return Some((
                "data_catalog.search_asset".to_owned(),
                serde_json::json!({ "query": prompt }),
            ));
        }
        tools
            .first()
            .map(|t| (t.name.clone(), serde_json::json!({})))
    }
}

#[async_trait]
impl LlmProvider for DeterministicFallbackProvider {
    fn mode_label(&self) -> &'static str {
        "deterministic-fallback"
    }

    fn resolve_model(&self, tier: ModelTier) -> String {
        format!("offline-fallback({})", tier.default_model_id())
    }

    async fn complete(
        &self,
        req: &LlmRequest,
        delta_tx: Option<&mpsc::Sender<LlmStreamDelta>>,
    ) -> Result<LlmResponse, AgentError> {
        // Check if the latest message already contains tool results (turn 2+ -> synthesize answer).
        let latest_has_tool_results = req.messages.last().is_some_and(|m| {
            m.content
                .iter()
                .any(|c| matches!(c, ContentBlock::ToolResult { .. }))
        });

        let latest_user_text = req
            .messages
            .iter()
            .rev()
            .find_map(|m| {
                (m.role == MessageRole::User).then(|| {
                    m.content
                        .iter()
                        .filter_map(|c| match c {
                            ContentBlock::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
            })
            .unwrap_or_default();

        if !latest_has_tool_results
            && !req.tools.is_empty()
            && let Some((tool_name, args)) = Self::pick_fallback_tool(&latest_user_text, &req.tools)
        {
            return Ok(LlmResponse {
                model_id: self.resolve_model(req.model_tier),
                provider_mode: self.mode_label().to_owned(),
                content: vec![ContentBlock::ToolUse {
                    id: "toolu_offline_1".to_owned(),
                    name: tool_name,
                    input: args,
                }],
                stop_reason: LlmStopReason::ToolUse,
                usage: TokenUsage {
                    input_tokens: 240,
                    output_tokens: 48,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                },
            });
        }

        // Synthesize grounded summary from any tool results present in the last user message.
        let tool_summaries: Vec<String> = req
            .messages
            .last()
            .map(|m| {
                m.content
                    .iter()
                    .filter_map(|c| match c {
                        ContentBlock::ToolResult {
                            content, is_error, ..
                        } => {
                            let clean: String = content
                                .lines()
                                .filter(|line| {
                                    let t = line.trim();
                                    !t.starts_with("<untrusted_tool_data")
                                        && t != "</untrusted_tool_data>"
                                })
                                .collect::<Vec<_>>()
                                .join(" ");
                            let snippet: String = clean.trim().chars().take(280).collect();
                            Some(if *is_error {
                                format!("Tool blocked/error: {snippet}")
                            } else {
                                snippet
                            })
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let initial_user_text = req
            .messages
            .iter()
            .find_map(|m| {
                (m.role == MessageRole::User).then(|| {
                    m.content
                        .iter()
                        .filter_map(|c| match c {
                            ContentBlock::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
            })
            .unwrap_or_default();

        let answer = if let Some(structured) =
            synthesize_inline_assist_fallback(&initial_user_text, &tool_summaries)
        {
            structured
        } else if tool_summaries.is_empty() {
            format!(
                "Envoy (offline fallback — set ANTHROPIC_API_KEY for live Claude reasoning) processed your request with {} authorized MCP tools available.",
                req.tools.len()
            )
        } else {
            format!(
                "Envoy completed governed tool inspection (offline fallback — configure ANTHROPIC_API_KEY to enable live Claude synthesis):\n{}",
                tool_summaries.join("\n")
            )
        };

        if let Some(tx) = delta_tx {
            for chunk in answer.split_inclusive(' ') {
                let _ = tx.send(LlmStreamDelta::Text(chunk.to_owned())).await;
            }
        }

        Ok(LlmResponse {
            model_id: self.resolve_model(req.model_tier),
            provider_mode: self.mode_label().to_owned(),
            content: vec![ContentBlock::Text { text: answer }],
            stop_reason: LlmStopReason::EndTurn,
            usage: TokenUsage {
                input_tokens: 320,
                output_tokens: 96,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
        })
    }
}

fn synthesize_inline_assist_fallback(
    initial_user_text: &str,
    tool_summaries: &[String],
) -> Option<String> {
    let kind_line = initial_user_text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Inline AI Assist Kind:"))?;
    let kind = kind_line.trim();
    let domain_raw = initial_user_text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Domain:"))
        .map_or("enterprise", str::trim);
    let domain = if domain_raw.is_empty() || domain_raw.eq_ignore_ascii_case("all") {
        "enterprise"
    } else {
        domain_raw
    };
    let entity = initial_user_text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Entity:"))
        .map_or("asset", str::trim);
    let ctx_json: serde_json::Value = initial_user_text
        .split_once("Context JSON:")
        .and_then(|(_, rest)| serde_json::from_str(rest.trim()).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    let tool_note = if tool_summaries.is_empty() {
        String::new()
    } else {
        format!("\n- Grounded against live governed tool telemetry ({} check(s) reviewed).", tool_summaries.len())
    };

    let (reasoning, proposal) = match kind {
        "metadata_draft" => {
            let term = ctx_json
                .get("term_name")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(entity);
            let reasoning = format!(
                "- Reviewed business term **{term}** within domain `{domain}` for clarity, auditability, and alignment with enterprise governance standards.\n- Removed ambiguous shorthand and focused on scope, authoritative calculation/usage, and ownership accountability.{tool_note}"
            );
            let proposal = format!(
                "{term} is the governed business definition within the {domain} domain specifying the authoritative scope, calculation convention, and reporting usage across certified datasets and data products."
            );
            (reasoning, proposal)
        }
        "qa_draft_answer" => {
            let title = ctx_json
                .get("title")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(entity);
            let reasoning = format!(
                "- Analyzed the Q&A thread **\"{title}\"** in domain `{domain}` against governed glossary terms and certified asset contracts.\n- Structured a concise, actionable answer citing authoritative ownership and where consumers can verify live lineage and SLAs.{tool_note}"
            );
            let proposal = format!(
                "For \"{title}\" in the {domain} domain, use the certified domain datasets listed in the Data Catalog and verify the canonical business definition in the Business Glossary. All downstream reporting should align to the domain's governed calculation perspective and published freshness SLA; reach out to the assigned Sub-Domain Steward if a new attribute or exception is required."
            );
            (reasoning, proposal)
        }
        "glossary_collision" => {
            let token = ctx_json
                .get("shared_token")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(entity);
            let term_a = ctx_json
                .get("term_a")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Term A");
            let term_b = ctx_json
                .get("term_b")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Term B");
            let reasoning = format!(
                "- Compared colliding terms sharing `{token}`: **{term_a}** vs. **{term_b}**.\n- Evaluated whether both definitions represent distinct reporting perspectives or a true duplicate across domains.{tool_note}"
            );
            let proposal = format!(
                "Recommended Resolution: **Distinguish Perspectives in Search Lexicon** — retain both \"{term_a}\" and \"{term_b}\" with explicit domain/perspective qualifiers so search and semantic queries disambiguate `{token}` without breaking existing downstream consumers."
            );
            (reasoning, proposal)
        }
        "demand_triage" => {
            let title = ctx_json
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(entity);
            let req_dom = ctx_json
                .get("requesting_domain_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("source");
            let reasoning = format!(
                "- Screened proposed demand **\"{title}\"** (`{req_dom}` → `{domain}`) for duplicate backlog items and cross-domain dependencies.\n- Assessed regulatory urgency, consumer blast radius, and delivery effort.{tool_note}"
            );
            let proposal = format!(
                "- **Duplicate Check**: No exact duplicate detected; link to existing `{domain}` delivery epic in Jira if sharing upstream ingestion.\n- **Dependencies to Tag**: Tag `{req_dom}` (consumer validation) and `{domain}` (stewardship & SLA sign-off).\n- **Recommended Sizing**: Priority `P1 High` · Effort `M` (2–3 sprints including ODCS contract & DQ checks)."
            );
            (reasoning, proposal)
        }
        "compliance_brief" => {
            let reasoning = format!(
                "- Synthesized 6-pillar compliance posture for domain `{domain}` across Metadata, Privacy, Risk, AI Governance, Retention, and Classification.{tool_note}"
            );
            let proposal = format!(
                "**Executive Compliance Readiness ({domain})**:\n- **Metadata & Classification**: Close remaining uncertified column tags and confirm domain ownership attestation.\n- **Privacy & AI Governance**: Verify Cedar CLS masking on confidential fields and OBO delegation bounds for automated agents.\n- **Risk & Retention**: Remediate open P1/P2 ServiceNow DQ incidents and confirm retention schedules on authoritative datasets."
            );
            (reasoning, proposal)
        }
        "dq_cluster_triage" => {
            let asset_name = ctx_json
                .get("asset_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(entity);
            let dim = ctx_json
                .get("dq_dimension")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Quality");
            let reasoning = format!(
                "- Correlated repeated `{dim}` incidents on **{asset_name}** (`{entity}`) to isolate the shared upstream failure pattern.{tool_note}"
            );
            let proposal = format!(
                "**Root-Cause Hypothesis ({asset_name})**: Recurring `{dim}` regressions indicate an upstream timing/schema race prior to publication.\n- Add a pre-publish readiness gate before downstream exposure.\n- Open a ServiceNow Problem (`PRB`) ticket to track permanent pipeline remediation.\n- Add an automated ODCS `{dim}` assertion with alerting to the domain's Microsoft Teams channel."
            );
            (reasoning, proposal)
        }
        "dq_blind_spot_rules" => {
            let asset_name = ctx_json
                .get("asset_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(entity);
            let missing = ctx_json
                .get("missing_dimensions")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Validity, Consistency");
            let reasoning = format!(
                "- Inspected missing DQ coverage dimensions ({missing}) on **{asset_name}** (`{entity}`) to recommend concrete, low-noise ODCS contract checks.{tool_note}"
            );
            let proposal = format!(
                "1. **Freshness / Completeness Gate**: Assert partition arrival within SLA and non-null primary keys on `{entity}`.\n2. **Validity Constraint**: Validate domain enumerations and numeric range bounds across critical columns.\n3. **Cross-Dataset Consistency**: Reconcile row totals and key referential integrity against upstream authoritative sources to close `{missing}` gaps."
            );
            (reasoning, proposal)
        }
        _ => return None,
    };

    Some(format!(
        "<reasoning>\n{reasoning}\n</reasoning>\n<proposal>\n{proposal}\n</proposal>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_roundtrip_encodes_dots_for_anthropic() {
        let tools = vec![LlmToolDefinition {
            name: "data_catalog.search_asset".to_owned(),
            description: "Search catalog".to_owned(),
            input_schema: serde_json::json!({"type": "object"}),
        }];
        let enc = encode_anthropic_tool_name("data_catalog.search_asset");
        assert_eq!(enc, "data_catalog__search_asset");
        assert_eq!(
            decode_anthropic_tool_name(&enc, &tools),
            "data_catalog.search_asset"
        );
    }

    #[test]
    fn sse_accumulator_parses_streaming_text_and_tool_use() {
        let tools = vec![LlmToolDefinition {
            name: "workflows.list_tasks".to_owned(),
            description: "List open tasks".to_owned(),
            input_schema: serde_json::json!({"type": "object"}),
        }];
        let mut acc = AnthropicSseAccumulator::default();
        acc.apply_event(&serde_json::json!({
            "type": "message_start",
            "message": {
                "model": "claude-sonnet-4-6",
                "usage": { "input_tokens": 500, "cache_read_input_tokens": 1200 }
            }
        }));
        acc.apply_event(&serde_json::json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": { "type": "text", "text": "" }
        }));
        let d1 = acc.apply_event(&serde_json::json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": "Checking tasks..." }
        }));
        assert_eq!(d1, Some(LlmStreamDelta::Text("Checking tasks...".to_owned())));

        acc.apply_event(&serde_json::json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_01",
                "name": "workflows__list_tasks"
            }
        }));
        acc.apply_event(&serde_json::json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": { "type": "input_json_delta", "partial_json": "{\"status\":\"open\"}" }
        }));
        acc.apply_event(&serde_json::json!({
            "type": "message_delta",
            "delta": { "stop_reason": "tool_use" },
            "usage": { "output_tokens": 42 }
        }));

        let resp = acc.finish("claude-sonnet-4-6", &tools);
        assert_eq!(resp.stop_reason, LlmStopReason::ToolUse);
        assert_eq!(resp.usage.input_tokens, 500);
        assert_eq!(resp.usage.cache_read_tokens, 1200);
        assert_eq!(resp.usage.output_tokens, 42);
        assert_eq!(resp.text_summary(), "Checking tasks...");
        let uses = resp.tool_uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].1, "workflows.list_tasks");
        assert_eq!(uses[0].2, serde_json::json!({"status": "open"}));
    }

    #[test]
    fn build_request_body_includes_prompt_cache_breakpoints() {
        let client = AnthropicClient::new(AnthropicConfig {
            api_key: "sk-ant-test".to_owned(),
            base_url: DEFAULT_ANTHROPIC_BASE_URL.to_owned(),
            model_standard: DEFAULT_MODEL_STANDARD.to_owned(),
            model_fast: DEFAULT_MODEL_FAST.to_owned(),
            model_deep: DEFAULT_MODEL_DEEP.to_owned(),
            timeout: Duration::from_secs(30),
        })
        .expect("client");

        let req = LlmRequest {
            model_tier: ModelTier::Standard,
            system_prompt: "You are Envoy.".to_owned(),
            messages: vec![LlmMessage::user_text("List my tasks")],
            tools: vec![LlmToolDefinition {
                name: "workflows.list_tasks".to_owned(),
                description: "List tasks".to_owned(),
                input_schema: serde_json::json!({"type": "object", "properties": {}}),
            }],
            tool_choice: Some(LlmToolChoice::Auto),
            max_tokens: 1024,
            enable_prompt_cache: true,
        };
        let body = client.build_request_body(&req, true);
        assert_eq!(body["model"], DEFAULT_MODEL_STANDARD);
        assert_eq!(body["stream"], true);
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(body["tools"][0]["name"], "workflows__list_tasks");
        assert_eq!(body["tools"][0]["cache_control"]["type"], "ephemeral");
    }
}
