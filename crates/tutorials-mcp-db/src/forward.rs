//! Outbound write-forwarding to `tutorials-main-srv-api` (OData V4 `*For` actions).
//!
//! Mirrors `srv-mcp/developer-service.js#forwardWriteToMainSrv`:
//! - [`DestinationWriteForwarder`] resolves the BTP Destination (`tutorials-main-srv-api`)
//!   via [`sap_btp_destination::DestinationClient`] and applies OAuth2 Client Credentials
//!   headers via [`sap_btp_destination::Destination::apply_auth_headers`].
//! - [`HttpWriteForwarder`] targets a static base URL with an optional bearer token
//!   (ideal for local development and `wiremock` integration tests).
//! - Application-level OData JSON `400`/`404` responses pass through as
//!   [`McpDbError::UpstreamError`]; non-JSON routing `404`s, `5xx`, destination failures,
//!   and network/timeout errors degrade gracefully to [`McpDbError::UpstreamUnavailable`] (503).

use crate::error::McpDbError;
use crate::models::{
    CompleteStepForward, ForwardActor, ManageMemoryForward, OptimizePromptForward,
    ResetProgressForward,
};
use async_trait::async_trait;
use reqwest::{Client, RequestBuilder, StatusCode};
use sap_btp_destination::DestinationClient;
use sap_btp_env::ensure_rustls_ring_provider;
use serde_json::{Map, Value};
use std::time::Duration;

/// Default outbound HTTP timeout for forwarded write actions.
const DEFAULT_FORWARD_TIMEOUT: Duration = Duration::from_secs(30);

/// Trait for forwarding mutating MCP actions to the main CAP service (`tutorials-srv`).
#[async_trait]
pub trait WriteForwarder: Send + Sync {
    /// Forward `complete_step` to `POST {url}/api/completeStepFor`.
    async fn complete_step(&self, input: CompleteStepForward) -> Result<Value, McpDbError>;

    /// Forward `reset_tutorial_progress` to `POST {url}/api/resetTutorialProgressFor`.
    async fn reset_tutorial_progress(
        &self,
        input: ResetProgressForward,
    ) -> Result<Value, McpDbError>;

    /// Forward `manage_my_memories` to `POST {url}/api/manageDeveloperMemoryFor`.
    async fn manage_my_memories(&self, input: ManageMemoryForward) -> Result<Value, McpDbError>;

    /// Forward `optimize_sap_prompt` to `POST {url}/api/optimizeSapPromptFor`.
    async fn optimize_sap_prompt(&self, input: OptimizePromptForward) -> Result<Value, McpDbError>;

    /// Fetch upstream CAP `tools/list` on `/mcp/{surface}` (`search`, `graph`, `homepage`) so
    /// `tutorials-mcp-rs` preserves 100% of CAP-only tools (Ontology Studio, `semantic_search`,
    /// OData `describe`/`query`, etc.) alongside native Rust tools.
    async fn forward_mcp_tools_list(&self, _surface: &str) -> Result<Vec<Value>, McpDbError> {
        Ok(Vec::new())
    }

    /// Forward a CAP-only `tools/call` on `/mcp/{surface}` (`search`, `graph`, `homepage`)
    /// transparently to `tutorials-srv`. Returns the raw MCP `result` object (`{ content, isError, ... }`).
    async fn forward_mcp_tool_call(
        &self,
        _surface: &str,
        tool_name: &str,
        _args: Value,
    ) -> Result<Value, McpDbError> {
        Err(McpDbError::UpstreamError {
            status: 404,
            body: format!("Unknown tool: {tool_name}"),
        })
    }
}

/// Production write-forwarder backed by [`sap_btp_destination::DestinationClient`].
#[derive(Clone)]
pub struct DestinationWriteForwarder {
    destination_client: DestinationClient,
    destination_name: String,
    http: Client,
}

impl DestinationWriteForwarder {
    /// Create a [`DestinationWriteForwarder`] targeting `destination_name` (typically
    /// `"tutorials-main-srv-api"`).
    pub fn new(
        destination_client: DestinationClient,
        destination_name: impl Into<String>,
    ) -> Result<Self, McpDbError> {
        let http = build_http_client(DEFAULT_FORWARD_TIMEOUT)?;
        Ok(Self {
            destination_client,
            destination_name: destination_name.into(),
            http,
        })
    }

    /// Create a [`DestinationWriteForwarder`] with a custom [`reqwest::Client`].
    #[must_use]
    pub fn with_http_client(
        destination_client: DestinationClient,
        destination_name: impl Into<String>,
        http: Client,
    ) -> Self {
        Self {
            destination_client,
            destination_name: destination_name.into(),
            http,
        }
    }

    async fn post_action(&self, action: &str, payload: Value) -> Result<Value, McpDbError> {
        let destination = self
            .destination_client
            .get(&self.destination_name)
            .await
            .map_err(|err| {
                tracing::warn!(
                    destination = %self.destination_name,
                    action,
                    error = %err,
                    "failed to resolve BTP destination for write-forward"
                );
                McpDbError::UpstreamUnavailable(format!(
                    "destination {} unavailable: {err}",
                    self.destination_name
                ))
            })?;

        let url = action_url(&destination.url, action);
        let req = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .json(&payload);
        let req = destination.apply_auth_headers(req, None);
        execute_forward_request(req, action).await
    }
}

#[async_trait]
impl WriteForwarder for DestinationWriteForwarder {
    async fn complete_step(&self, input: CompleteStepForward) -> Result<Value, McpDbError> {
        let payload = build_complete_step_payload(&input);
        self.post_action("completeStepFor", payload).await
    }

    async fn reset_tutorial_progress(
        &self,
        input: ResetProgressForward,
    ) -> Result<Value, McpDbError> {
        let payload = build_reset_progress_payload(&input);
        self.post_action("resetTutorialProgressFor", payload).await
    }

    async fn manage_my_memories(&self, input: ManageMemoryForward) -> Result<Value, McpDbError> {
        let payload = build_manage_memory_payload(&input);
        self.post_action("manageDeveloperMemoryFor", payload).await
    }

    async fn optimize_sap_prompt(&self, input: OptimizePromptForward) -> Result<Value, McpDbError> {
        let payload = build_optimize_prompt_payload(&input);
        self.post_action("optimizeSapPromptFor", payload).await
    }

    async fn forward_mcp_tools_list(&self, surface: &str) -> Result<Vec<Value>, McpDbError> {
        let destination = self
            .destination_client
            .get(&self.destination_name)
            .await
            .map_err(|err| {
                McpDbError::UpstreamUnavailable(format!(
                    "destination {} unavailable: {err}",
                    self.destination_name
                ))
            })?;
        post_mcp_surface_tools_list(&self.http, &destination.url, surface).await
    }

    async fn forward_mcp_tool_call(
        &self,
        surface: &str,
        tool_name: &str,
        args: Value,
    ) -> Result<Value, McpDbError> {
        let destination = self
            .destination_client
            .get(&self.destination_name)
            .await
            .map_err(|err| {
                McpDbError::UpstreamUnavailable(format!(
                    "destination {} unavailable: {err}",
                    self.destination_name
                ))
            })?;
        post_mcp_surface_tool_call(&self.http, &destination.url, surface, tool_name, args).await
    }
}

/// Simple static-URL write-forwarder for local development and `wiremock` integration tests.
#[derive(Clone)]
pub struct HttpWriteForwarder {
    base_url: String,
    bearer_token: Option<String>,
    http: Client,
}

impl HttpWriteForwarder {
    /// Create an [`HttpWriteForwarder`] targeting `base_url` with an optional static bearer token.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, McpDbError> {
        let http = build_http_client(DEFAULT_FORWARD_TIMEOUT)?;
        Ok(Self {
            base_url: base_url.into(),
            bearer_token,
            http,
        })
    }

    /// Create an [`HttpWriteForwarder`] with a custom [`reqwest::Client`].
    #[must_use]
    pub fn with_http_client(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        http: Client,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            bearer_token,
            http,
        }
    }

    async fn post_action(&self, action: &str, payload: Value) -> Result<Value, McpDbError> {
        let url = action_url(&self.base_url, action);
        let mut req = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .json(&payload);
        if let Some(token) = self.bearer_token.as_deref()
            && !token.is_empty()
        {
            req = req.bearer_auth(token);
        }
        execute_forward_request(req, action).await
    }
}

#[async_trait]
impl WriteForwarder for HttpWriteForwarder {
    async fn complete_step(&self, input: CompleteStepForward) -> Result<Value, McpDbError> {
        let payload = build_complete_step_payload(&input);
        self.post_action("completeStepFor", payload).await
    }

    async fn reset_tutorial_progress(
        &self,
        input: ResetProgressForward,
    ) -> Result<Value, McpDbError> {
        let payload = build_reset_progress_payload(&input);
        self.post_action("resetTutorialProgressFor", payload).await
    }

    async fn manage_my_memories(&self, input: ManageMemoryForward) -> Result<Value, McpDbError> {
        let payload = build_manage_memory_payload(&input);
        self.post_action("manageDeveloperMemoryFor", payload).await
    }

    async fn optimize_sap_prompt(&self, input: OptimizePromptForward) -> Result<Value, McpDbError> {
        let payload = build_optimize_prompt_payload(&input);
        self.post_action("optimizeSapPromptFor", payload).await
    }

    async fn forward_mcp_tools_list(&self, surface: &str) -> Result<Vec<Value>, McpDbError> {
        post_mcp_surface_tools_list(&self.http, &self.base_url, surface).await
    }

    async fn forward_mcp_tool_call(
        &self,
        surface: &str,
        tool_name: &str,
        args: Value,
    ) -> Result<Value, McpDbError> {
        post_mcp_surface_tool_call(&self.http, &self.base_url, surface, tool_name, args).await
    }
}

fn mcp_surface_url(base_url: &str, surface: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let root = trimmed.strip_suffix("/api").unwrap_or(trimmed);
    format!("{root}/mcp/{surface}")
}

fn decode_mcp_rpc_body(text: &str, op: &str) -> Result<Value, McpDbError> {
    let json_text = if text.trim_start().starts_with('{') {
        text
    } else {
        text.lines()
            .find_map(|l| l.strip_prefix("data: "))
            .unwrap_or(text)
    };
    serde_json::from_str(json_text).map_err(|e| {
        McpDbError::UpstreamUnavailable(format!("invalid JSON from upstream {op}: {e}"))
    })
}

async fn post_mcp_surface_tools_list(
    http: &Client,
    base_url: &str,
    surface: &str,
) -> Result<Vec<Value>, McpDbError> {
    let url = mcp_surface_url(base_url, surface);
    let rpc = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let resp = http
        .post(&url)
        .timeout(Duration::from_secs(5))
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .json(&rpc)
        .send()
        .await
        .map_err(|e| {
            McpDbError::UpstreamUnavailable(format!(
                "upstream /mcp/{surface} tools/list failed: {e}"
            ))
        })?;
    if !resp.status().is_success() {
        return Err(McpDbError::UpstreamUnavailable(format!(
            "upstream /mcp/{surface} tools/list returned HTTP {}",
            resp.status()
        )));
    }
    let text = resp.text().await.map_err(|e| {
        McpDbError::UpstreamUnavailable(format!("read /mcp/{surface} tools/list failed: {e}"))
    })?;
    let parsed = decode_mcp_rpc_body(&text, "tools/list")?;
    Ok(parsed
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

async fn post_mcp_surface_tool_call(
    http: &Client,
    base_url: &str,
    surface: &str,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, McpDbError> {
    let url = mcp_surface_url(base_url, surface);
    let rpc = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        }
    });
    let resp = http
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .json(&rpc)
        .send()
        .await
        .map_err(|e| {
            McpDbError::UpstreamUnavailable(format!(
                "forward /mcp/{surface}::{tool_name} failed: {e}"
            ))
        })?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| {
        McpDbError::UpstreamUnavailable(format!(
            "read /mcp/{surface}::{tool_name} body failed: {e}"
        ))
    })?;
    if !status.is_success() {
        return Err(McpDbError::UpstreamUnavailable(format!(
            "upstream /mcp/{surface}::{tool_name} returned HTTP {status}"
        )));
    }
    let parsed = decode_mcp_rpc_body(&text, tool_name)?;
    if let Some(err_msg) = parsed
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Err(McpDbError::UpstreamError {
            status: 400,
            body: err_msg.to_owned(),
        });
    }
    Ok(parsed.get("result").cloned().unwrap_or(parsed))
}

// ---------------------------------------------------------------------------
// Shared HTTP & payload construction helpers
// ---------------------------------------------------------------------------

fn build_http_client(timeout: Duration) -> Result<Client, McpDbError> {
    ensure_rustls_ring_provider();
    Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|err| McpDbError::UpstreamUnavailable(format!("http client init failed: {err}")))
}

fn action_url(base_url: &str, action: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/api") {
        format!("{trimmed}/{action}")
    } else {
        format!("{trimmed}/api/{action}")
    }
}

fn insert_actor_fields(map: &mut Map<String, Value>, actor: &ForwardActor) {
    match actor {
        ForwardActor::LegacySapId(sap_id) => {
            map.insert("actingSapId".to_owned(), Value::String(sap_id.clone()));
        }
        ForwardActor::ManagedPrincipal {
            acting_owner_id,
            actor_token,
        } => {
            map.insert(
                "actingOwnerId".to_owned(),
                Value::String(acting_owner_id.clone()),
            );
            map.insert("actorToken".to_owned(), Value::String(actor_token.clone()));
        }
    }
}

fn build_complete_step_payload(input: &CompleteStepForward) -> Value {
    let mut map = Map::new();
    insert_actor_fields(&mut map, &input.actor);
    map.insert("slug".to_owned(), Value::String(input.slug.clone()));
    map.insert("stepNumber".to_owned(), Value::from(input.step_number));
    Value::Object(map)
}

fn build_reset_progress_payload(input: &ResetProgressForward) -> Value {
    let mut map = Map::new();
    insert_actor_fields(&mut map, &input.actor);
    map.insert("slug".to_owned(), Value::String(input.slug.clone()));
    Value::Object(map)
}

fn build_manage_memory_payload(input: &ManageMemoryForward) -> Value {
    let mut map = Map::new();
    insert_actor_fields(&mut map, &input.actor);
    map.insert("action".to_owned(), Value::String(input.action.clone()));
    map.insert(
        "category".to_owned(),
        match &input.category {
            Some(c) => Value::String(c.clone()),
            None => Value::Null,
        },
    );
    map.insert(
        "content".to_owned(),
        match &input.content {
            Some(c) => Value::String(c.clone()),
            None => Value::Null,
        },
    );
    map.insert(
        "memoryId".to_owned(),
        match &input.memory_id {
            Some(id) => Value::String(id.clone()),
            None => Value::Null,
        },
    );
    Value::Object(map)
}

fn build_optimize_prompt_payload(input: &OptimizePromptForward) -> Value {
    let mut map = Map::new();
    insert_actor_fields(&mut map, &input.actor);
    map.insert("prompt".to_owned(), Value::String(input.prompt.clone()));
    map.insert(
        "targetRuntime".to_owned(),
        Value::String(
            input
                .target_runtime
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("coding-agent")
                .to_owned(),
        ),
    );
    map.insert(
        "domains".to_owned(),
        if input.domains.is_empty() {
            Value::Null
        } else {
            Value::Array(input.domains.iter().cloned().map(Value::String).collect())
        },
    );
    map.insert(
        "pillars".to_owned(),
        if input.pillars.is_empty() {
            Value::Null
        } else {
            Value::Array(input.pillars.iter().cloned().map(Value::String).collect())
        },
    );
    map.insert(
        "guardrails".to_owned(),
        if input.guardrails.is_empty() {
            Value::Null
        } else {
            Value::Array(
                input
                    .guardrails
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            )
        },
    );
    map.insert(
        "includeDeveloperMemory".to_owned(),
        Value::Bool(input.include_developer_memory.unwrap_or(false)),
    );
    map.insert(
        "jouleWizardJson".to_owned(),
        match &input.joule_wizard_json {
            Some(j) => Value::String(j.clone()),
            None => Value::Null,
        },
    );
    Value::Object(map)
}

/// Returns `true` when an upstream `400`/`404` HTTP response is a genuine CAP/OData JSON
/// application error (not an HTML/plain-text CF router 404).
fn is_odata_application_error(status: StatusCode, content_type: &str, body: &str) -> bool {
    if status != StatusCode::BAD_REQUEST && status != StatusCode::NOT_FOUND {
        return false;
    }
    if !content_type.is_empty()
        && !content_type
            .to_ascii_lowercase()
            .contains("application/json")
    {
        return false;
    }
    if body.trim_start().starts_with('<') {
        return false;
    }
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").cloned())
        .is_some_and(|e| e.is_object())
}

async fn execute_forward_request(req: RequestBuilder, action: &str) -> Result<Value, McpDbError> {
    let res = req.send().await.map_err(|err| {
        tracing::warn!(action, error = %err, "write-forward transport error");
        McpDbError::UpstreamUnavailable(format!("{action} transport error: {err}"))
    })?;

    let status = res.status();
    let content_type = res
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let body = res.text().await.unwrap_or_default();

    if status.is_success() {
        if body.trim().is_empty() {
            return Ok(Value::Null);
        }
        return serde_json::from_str::<Value>(&body).map_err(|err| {
            McpDbError::UpstreamUnavailable(format!(
                "{action} returned non-JSON success body: {err}"
            ))
        });
    }

    if is_odata_application_error(status, &content_type, &body) {
        return Err(McpDbError::UpstreamError {
            status: status.as_u16(),
            body,
        });
    }

    let truncated: String = body.chars().take(300).collect();
    tracing::warn!(
        action,
        status = status.as_u16(),
        body = %truncated,
        "write-forward upstream failure (degrading to 503)"
    );
    Err(McpDbError::UpstreamUnavailable(format!(
        "{action} upstream returned HTTP {}: {}",
        status.as_u16(),
        truncated
    )))
}
