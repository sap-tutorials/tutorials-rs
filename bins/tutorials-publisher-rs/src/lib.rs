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
use std::sync::Arc;
use tutorials_webhook::DeliveryReplayCache;

/// Build the full Axum router for `tutorials-publisher-rs`.
pub fn build_router(state: AppState) -> Router {
    let append_limit = state.append_max_body_bytes;
    let append_route = post(handlers::append_handler).layer(DefaultBodyLimit::max(append_limit));
    let preview_route =
        post(handlers::preview_render_handler).layer(DefaultBodyLimit::max(50 * 1024 * 1024));

    // Enforce bearer authentication BEFORE buffering 50–100 MiB request bodies (MED-14).
    let bearer_protected = Router::new()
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
        .route("/content/preview/render", preview_route)
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            handlers::require_bearer_auth_middleware,
        ));

    let webhook_protected = Router::new()
        .route(
            "/content/webhook/tutorial-updated",
            post(handlers::webhook_tutorial_updated_handler),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            handlers::require_webhook_preauth_middleware,
        ));

    Router::new()
        .route("/health/ready", get(handlers::health_ready))
        .merge(bearer_protected)
        .merge(webhook_protected)
        .route(
            "/content/feeds/sitemap.xml",
            get(handlers::feed_sitemap_xml_handler),
        )
        .route(
            "/content/feeds/llms.txt",
            get(handlers::feed_llms_txt_handler),
        )
        .route(
            "/content/feeds/llms-full.txt",
            get(handlers::feed_llms_full_txt_handler),
        )
        .layer(axum::Extension(Arc::new(DeliveryReplayCache::default())))
        .layer(axum::middleware::from_fn(correlation_id_middleware))
        .with_state(state)
}
