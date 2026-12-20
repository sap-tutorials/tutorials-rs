//! Axum HTTP route handlers for `/mcp-auth/*`, `/mcp-pat/*`, `/mcp/*`, and `/health/ready`.

use crate::auth::{JwtAuthBackend, authenticate_jwt, authenticate_pat};
use crate::prompts::{get_prompt_json, list_prompts_json};
use crate::protocol::{JsonRpcRequest, JsonRpcResponse, initialize_result, render_rpc_response};
use crate::tools::{McpSurface, ToolContext, dispatch_tool, list_tools_for_surface};
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tutorials_mcp_db::{McpStore, RESOURCE_LIST_CAP, ResolvedUser, WriteForwarder};
use tutorials_step_slicer::StepSliceCache;

const UPSTREAM_TOOLS_TTL: Duration = Duration::from_secs(600);
type UpstreamToolsCache = RwLock<HashMap<&'static str, (Instant, Vec<Value>)>>;
static UPSTREAM_TOOLS_CACHE: LazyLock<UpstreamToolsCache> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

async fn merged_tools_for_surface(state: &McpAppState, surface: McpSurface) -> Vec<Value> {
    let mut tools: Vec<Value> = list_tools_for_surface(surface)
        .into_iter()
        .filter_map(|t| serde_json::to_value(t).ok())
        .collect();

    if !matches!(
        surface,
        McpSurface::Search | McpSurface::Graph | McpSurface::Homepage
    ) {
        return tools;
    }

    let key = surface.label();
    let cached_upstream = {
        let guard = UPSTREAM_TOOLS_CACHE.read().await;
        guard
            .get(key)
            .filter(|(ts, _)| ts.elapsed() < UPSTREAM_TOOLS_TTL)
            .map(|(_, items)| items.clone())
    };
    let upstream = match cached_upstream {
        Some(items) => items,
        None => match state.forwarder.forward_mcp_tools_list(key).await {
            Ok(items) if !items.is_empty() => {
                let mut guard = UPSTREAM_TOOLS_CACHE.write().await;
                guard.insert(key, (Instant::now(), items.clone()));
                items
            }
            _ => Vec::new(),
        },
    };

    if !upstream.is_empty() {
        let mut seen: HashSet<String> = tools
            .iter()
            .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        for item in upstream {
            if let Some(name) = item.get("name").and_then(Value::as_str)
                && seen.insert(name.to_owned())
            {
                tools.push(item);
            }
        }
    }
    tools
}

#[derive(Clone)]
pub struct McpAppState {
    pub store: Arc<dyn McpStore>,
    pub forwarder: Arc<dyn WriteForwarder>,
    pub jwt_backend: Option<Arc<dyn JwtAuthBackend>>,
    pub slice_cache: StepSliceCache,
    pub http_client: reqwest::Client,
    pub mcp_auth_enabled: bool,
    pub mcp_resources_enabled: bool,
    pub mcp_prompts_enabled: bool,
    pub kg_step_slicer_enabled: bool,
    pub prompt_optimizer_enabled: bool,
    pub namespace: String,
}

/// `GET /health/ready`
pub async fn health_ready(State(state): State<McpAppState>) -> Response {
    match state.store.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "service": "tutorials-mcp-rs",
                "namespace": state.namespace,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("readiness check failed: {err}") })),
        )
            .into_response(),
    }
}

/// Authenticated OAuth (`/mcp-auth/*`) handler.
pub async fn mcp_auth_handler(
    state: McpAppState,
    surface: McpSurface,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.mcp_auth_enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Authenticated MCP is disabled (MCP_AUTH_ENABLED=false)" })),
        )
            .into_response();
    }
    let user = match authenticate_jwt(&headers, state.jwt_backend.as_ref(), &state.store).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    handle_mcp_rpc(&state, surface, &headers, &body, Some(&user)).await
}

/// Personal Access Token (`/mcp-pat/*`) handler.
pub async fn mcp_pat_handler(
    state: McpAppState,
    surface: McpSurface,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_id = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("id").cloned())
        .unwrap_or(Value::Null);
    let user = match authenticate_pat(&headers, req_id, &state.store).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    handle_mcp_rpc(&state, surface, &headers, &body, Some(&user)).await
}

/// Public anonymous (`/mcp/*`) handler.
pub async fn mcp_public_handler(
    state: McpAppState,
    surface: McpSurface,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_mcp_rpc(&state, surface, &headers, &body, None).await
}

async fn handle_mcp_rpc(
    state: &McpAppState,
    surface: McpSurface,
    headers: &HeaderMap,
    body: &[u8],
    user: Option<&ResolvedUser>,
) -> Response {
    let req: JsonRpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let resp =
                JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"), None);
            return render_rpc_response(StatusCode::BAD_REQUEST, headers, &resp);
        }
    };

    // JSON-RPC notifications (no `id` or `notifications/*`) return 202 Accepted with empty body.
    if req.method.starts_with("notifications/") && req.id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = req.id.clone().unwrap_or(Value::Null);

    let resources_on = surface == McpSurface::Graph && state.mcp_resources_enabled;
    let prompts_on = surface == McpSurface::Graph && state.mcp_prompts_enabled;

    let rpc_resp = match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            initialize_result(surface.label(), resources_on, prompts_on),
        ),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => {
            let tools = merged_tools_for_surface(state, surface).await;
            JsonRpcResponse::ok(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let tool_name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            if tool_name.is_empty() {
                JsonRpcResponse::err(id, -32602, "tools/call requires params.name", None)
            } else {
                let tool_args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let ctx = ToolContext {
                    store: &state.store,
                    forwarder: &state.forwarder,
                    slice_cache: &state.slice_cache,
                    http_client: &state.http_client,
                    kg_step_slicer_enabled: state.kg_step_slicer_enabled,
                    prompt_optimizer_enabled: state.prompt_optimizer_enabled,
                    user,
                };
                let outcome = dispatch_tool(surface, tool_name, &tool_args, &ctx).await;
                JsonRpcResponse::ok(id, outcome)
            }
        }
        "resources/templates/list" if resources_on => JsonRpcResponse::ok(
            id,
            json!({
                "resourceTemplates": [
                    {
                        "uriTemplate": "tutorial://{slug}",
                        "name": "SAP Developer Tutorial",
                        "description": "Published tutorial metadata and ordered step titles",
                        "mimeType": "application/json"
                    },
                    {
                        "uriTemplate": "mission://{slug}",
                        "name": "SAP Learning Mission",
                        "description": "Published mission metadata and ordered tutorials",
                        "mimeType": "application/json"
                    },
                    {
                        "uriTemplate": "concept://{id}",
                        "name": "Knowledge Graph Concept",
                        "description": "Active SAP Knowledge Graph concept envelope",
                        "mimeType": "application/json"
                    }
                ]
            }),
        ),
        "resources/list" if resources_on => {
            let has_prerelease = user.map(|u| u.has_prerelease).unwrap_or(false);
            let mut entries = Vec::new();
            for kind in ["tutorial", "mission", "concept"] {
                if let Ok(items) = state
                    .store
                    .list_resource_slugs(kind, has_prerelease, RESOURCE_LIST_CAP)
                    .await
                {
                    for item in items {
                        entries.push(json!({
                            "uri": item.uri,
                            "name": item.name,
                            "mimeType": "application/json"
                        }));
                    }
                }
            }
            JsonRpcResponse::ok(id, json!({ "resources": entries }))
        }
        "resources/read" if resources_on => {
            let uri = req.params.get("uri").and_then(Value::as_str).unwrap_or("");
            let has_prerelease = user.map(|u| u.has_prerelease).unwrap_or(false);
            match read_mcp_resource(&state.store, uri, has_prerelease).await {
                Ok(text) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": text,
                        }]
                    }),
                ),
                Err(msg) => JsonRpcResponse::err(id, -32602, msg, None),
            }
        }
        "prompts/list" if prompts_on => JsonRpcResponse::ok(id, list_prompts_json()),
        "prompts/get" if prompts_on => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args: HashMap<String, String> = req
                .params
                .get("arguments")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            match get_prompt_json(name, &args) {
                Ok(res) => JsonRpcResponse::ok(id, res),
                Err(msg) => JsonRpcResponse::err(id, -32602, msg, None),
            }
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}"), None),
    };

    render_rpc_response(StatusCode::OK, headers, &rpc_resp)
}

async fn read_mcp_resource(
    store: &Arc<dyn McpStore>,
    uri: &str,
    has_prerelease: bool,
) -> Result<String, String> {
    if let Some(slug) = uri.strip_prefix("tutorial://") {
        let res = store
            .read_tutorial_resource(slug, has_prerelease)
            .await
            .map_err(|e| e.to_string())?;
        return serde_json::to_string(&res).map_err(|e| e.to_string());
    }
    if let Some(slug) = uri.strip_prefix("mission://") {
        let res = store
            .read_mission_resource(slug, has_prerelease)
            .await
            .map_err(|e| e.to_string())?;
        return serde_json::to_string(&res).map_err(|e| e.to_string());
    }
    if let Some(id) = uri.strip_prefix("concept://") {
        let res = store
            .read_concept_resource(id)
            .await
            .map_err(|e| e.to_string())?;
        return serde_json::to_string(&res).map_err(|e| e.to_string());
    }
    Err(format!("Unsupported resource URI: {uri}"))
}
