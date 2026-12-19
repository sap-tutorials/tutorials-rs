//! Library root for `tutorials-publisher-rs` (exposes [`build_router`] for integration tests).

pub mod auth;
pub mod binary_batch;
pub mod config;
pub mod handlers;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use handlers::AppState;
use sap_btp_observability::correlation_id_middleware;

/// Build the full Axum router for `tutorials-publisher-rs`.
pub fn build_router(state: AppState) -> Router {
    let append_limit = state.append_max_body_bytes;
    let append_route = post(handlers::append_handler).layer(DefaultBodyLimit::max(append_limit));

    Router::new()
        .route("/health/ready", get(handlers::health_ready))
        .route("/content/publish/begin", post(handlers::begin_handler))
        .route("/content/publish/append", append_route)
        .route(
            "/content/publish/render-concepts",
            post(handlers::render_concepts_handler),
        )
        .route(
            "/content/publish/render-topics",
            post(handlers::render_topics_handler),
        )
        .route(
            "/content/publish/render-channels",
            post(handlers::render_channels_handler),
        )
        .route("/content/publish/commit", post(handlers::commit_handler))
        .route("/content/publish/abort", post(handlers::abort_handler))
        .route(
            "/content/images/backfill",
            post(handlers::backfill_images_handler),
        )
        .route(
            "/content/webhook/tutorial-updated",
            post(handlers::webhook_tutorial_updated_handler),
        )
        .layer(axum::middleware::from_fn(correlation_id_middleware))
        .with_state(state)
}
