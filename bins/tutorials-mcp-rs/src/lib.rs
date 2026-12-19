//! Library root for `tutorials-mcp-rs` (exposes [`build_router`] for integration tests).

pub mod auth;
pub mod config;
pub mod handlers;
pub mod news;
pub mod prompts;
pub mod protocol;
pub mod tools;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use handlers::{McpAppState, health_ready, mcp_auth_handler, mcp_pat_handler, mcp_public_handler};
use sap_btp_observability::correlation_id_middleware;
use tools::McpSurface;

/// Build the unified Axum router exposing:
/// - `/health/ready`
/// - `/mcp-auth/api` & `/mcp-auth/homepage` (OAuth IAS + XSUAA)
/// - `/mcp-pat/{api,search,graph,homepage}` (Personal Access Token)
/// - `/mcp/{search,graph,homepage}` (public anonymous)
pub fn build_router(state: McpAppState) -> Router {
    Router::new()
        .route("/health/ready", get(health_ready))
        // OAuth / IAS + XSUAA authenticated surfaces (replaces tutorials-srv-mcp)
        .route(
            "/mcp-auth/api",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_auth_handler(s, McpSurface::DeveloperApi, h, b).await
                },
            ),
        )
        .route(
            "/mcp-auth/homepage",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_auth_handler(s, McpSurface::Homepage, h, b).await
                },
            ),
        )
        // PAT-authenticated surfaces
        .route(
            "/mcp-pat/api",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_pat_handler(s, McpSurface::DeveloperApi, h, b).await
                },
            ),
        )
        .route(
            "/mcp-pat/search",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_pat_handler(s, McpSurface::Search, h, b).await
                },
            ),
        )
        .route(
            "/mcp-pat/graph",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_pat_handler(s, McpSurface::Graph, h, b).await
                },
            ),
        )
        .route(
            "/mcp-pat/homepage",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_pat_handler(s, McpSurface::Homepage, h, b).await
                },
            ),
        )
        // Public anonymous surfaces
        .route(
            "/mcp/search",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_public_handler(s, McpSurface::Search, h, b).await
                },
            ),
        )
        .route(
            "/mcp/graph",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_public_handler(s, McpSurface::Graph, h, b).await
                },
            ),
        )
        .route(
            "/mcp/homepage",
            post(
                |State(s): State<McpAppState>, h: HeaderMap, b: Bytes| async move {
                    mcp_public_handler(s, McpSurface::Homepage, h, b).await
                },
            ),
        )
        .layer(axum::middleware::from_fn(correlation_id_middleware))
        .with_state(state)
}
