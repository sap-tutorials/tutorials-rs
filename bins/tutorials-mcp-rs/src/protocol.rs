//! Stateless Streamable HTTP MCP (JSON-RPC 2.0) envelope, tool/resource/prompt metadata,
//! and JSON vs SSE (`text/event-stream`) response formatting.

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "tutorials-mcp-rs";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Inbound JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outbound JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// MCP Tool definition returned by `tools/list`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Wrap a structured JSON tool result into the standard MCP `tools/call` response shape.
pub fn tool_result_json(payload: &Value) -> Value {
    let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false,
    })
}

/// Wrap an application-level tool error into MCP `tools/call` `isError: true`.
pub fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

/// Return true if caller explicitly requested SSE stream framing alongside JSON
/// (matching `mcp-compose-router.js` Streamable HTTP negotiation).
pub fn prefers_sse(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    lower.contains("text/event-stream") && !lower.contains("application/json")
}

/// Serialize a JSON-RPC response either as `application/json` or Streamable HTTP SSE.
pub fn render_rpc_response(
    status: StatusCode,
    headers: &HeaderMap,
    payload: &JsonRpcResponse,
) -> Response {
    if prefers_sse(headers) {
        let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
        let body = format!("event: message\ndata: {data}\n\n");
        let mut resp = (status, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        resp
    } else {
        (status, Json(payload)).into_response()
    }
}

/// Standard `initialize` result advertising protocol version and enabled capabilities.
pub fn initialize_result(
    service_label: &str,
    resources_enabled: bool,
    prompts_enabled: bool,
) -> Value {
    let mut caps = json!({
        "tools": { "listChanged": false },
    });
    if resources_enabled {
        caps["resources"] = json!({ "subscribe": false, "listChanged": false });
    }
    if prompts_enabled {
        caps["prompts"] = json!({ "listChanged": false });
    }
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": caps,
        "serverInfo": {
            "name": format!("{SERVER_NAME}/{service_label}"),
            "version": SERVER_VERSION,
        }
    })
}
