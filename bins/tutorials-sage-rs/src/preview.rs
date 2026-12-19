//! Backpressure-safe `/preview/render` engine powered by `tutorials-parser` + `tutorials-renderer`.
//!
//! Zero Hugo subprocesses, zero 248 MB `hugo/static` disk mount, and fixes the Node `srv-sage`
//! pre-semaphore 50 MB memory-buffering bug by acquiring the concurrency [`tokio::sync::Semaphore`]
//! permit BEFORE reading the HTTP request body stream.

use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tutorials_parser::{Channel, ComposeOptions, compose_tutorial};
use tutorials_renderer::{TutorialRenderOptions, render_standalone_preview_html};

/// Preview render input matching `POST /preview/render` JSON (`{ markdown, rulesVr? }`).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewRenderInput {
    pub markdown: String,
    #[serde(default)]
    pub rules_vr: Option<String>,
}

/// Pluggable preview renderer (powered by pure-Rust `tutorials-parser` + `tutorials-renderer`).
#[async_trait]
pub trait PreviewRenderer: Send + Sync {
    async fn render(&self, input: &PreviewRenderInput) -> Result<String, String>;
}

/// Concurrency semaphore guarding `/preview/render` BEFORE reading the request body.
#[derive(Clone)]
pub struct PreviewGate {
    semaphore: Arc<Semaphore>,
    queue_timeout: Duration,
    max_body_bytes: usize,
}

impl PreviewGate {
    pub fn new(max_concurrent: usize, queue_timeout_ms: u64, max_body_bytes: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            queue_timeout: Duration::from_millis(queue_timeout_ms.max(1)),
            max_body_bytes,
        }
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Acquire a render slot before reading the body; returns `None` on queue timeout (→ HTTP 503).
    pub async fn acquire_before_body(&self) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(self.queue_timeout, self.semaphore.clone().acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
    }
}

/// Pure-Rust zero-Hugo tutorial preview renderer backed by `tutorials-parser` + `tutorials-renderer`.
///
/// Emits full U1 Object Page DOM (`.op-page`, `<main class="tutorial-main op-twocol">`,
/// `<section class="step" data-step="N" data-step-number="N">`, v2 directives, option tabs,
/// branch mounts, `rules.vr` validation mounts, raster data URLs allowed, SVG data URLs blocked).
pub struct NativePreviewRenderer;

#[async_trait]
impl PreviewRenderer for NativePreviewRenderer {
    async fn render(&self, input: &PreviewRenderInput) -> Result<String, String> {
        let compose_opts = ComposeOptions {
            slug: "sage-preview".to_owned(),
            channel: Channel::Preview,
            repo_name: None,
            branch: None,
            allow_preview_data_urls: true,
        };
        let composed = compose_tutorial(&input.markdown, input.rules_vr.as_deref(), &compose_opts)
            .map_err(|e| e.to_string())?;

        let render_opts = TutorialRenderOptions {
            allow_preview_data_urls: true,
            include_vue_mounts: true,
            mission_slug: None,
            is_preview: true,
        };
        Ok(render_standalone_preview_html(&composed, &render_opts))
    }
}

/// Escape an error into an HTTP 200 HTML error page matching `srv-sage/preview-renderer.js`.
pub fn render_error_html(message: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Preview Render Error</title></head><body><main class="sage-preview-error"><h1>Preview Render Error</h1><pre>{}</pre></main></body></html>"#,
        tutorials_renderer::escape_html(message),
    )
}
