//! Library root for `tutorials-sage-rs` (exposes [`build_router`] for integration tests).

pub mod auth;
pub mod config;
pub mod handlers;
pub mod odata_params;
pub mod preview;
pub mod semver_gate;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use handlers::{
    SageAppState, author_get_handler, author_post_handler, health_ready, healthz,
    preview_render_handler, sage_release_download_handler, sage_version_handler,
    version_gate_middleware,
};
use sap_btp_observability::correlation_id_middleware;

/// Build the Axum router for `tutorials-sage-rs`.
///
/// Note: `/preview/render` disables Axum's default 2 MiB extractor limit because
/// `preview_render_handler` acquires `PreviewGate` BEFORE enforcing `max_body_bytes` (50 MiB).
pub fn build_router(state: SageAppState) -> Router {
    let preview_route = post(preview_render_handler).layer(DefaultBodyLimit::disable());

    Router::new()
        .route("/healthz", get(healthz))
        .route("/health/ready", get(health_ready))
        .route("/api/sage/version", get(sage_version_handler))
        .route(
            "/api/sage/releases/{version}/download",
            get(sage_release_download_handler),
        )
        .route("/preview/render", preview_route)
        .route(
            "/author/{*segment}",
            get(author_get_handler).post(author_post_handler),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            version_gate_middleware,
        ))
        .layer(axum::middleware::from_fn(correlation_id_middleware))
        .with_state(state)
}
