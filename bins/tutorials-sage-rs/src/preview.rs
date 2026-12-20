//! Backpressure-safe `/preview/render` engine powered by `tutorials-parser` + `tutorials-renderer`.
//!
//! Zero Hugo subprocesses, zero 248 MB `hugo/static` disk mount, and fixes the Node `srv-sage`
//! pre-semaphore 50 MB memory-buffering bug by acquiring the concurrency [`tokio::sync::Semaphore`]
//! permit BEFORE reading the HTTP request body stream.

use async_trait::async_trait;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tutorials_parser::{Channel, ComposeOptions, compose_tutorial};
use tutorials_renderer::{
    TutorialRenderOptions, render_standalone_preview_html, render_tutorial_full_doc,
};
use tutorials_sage_db::SageStore;
use tutorials_shell::{ParsedShell, parse_shell};

const SHELL_CACHE_TTL: Duration = Duration::from_secs(300);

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
/// When connected to HANA (`with_store`), loads and caches the active `__shell__` chrome (5-min TTL)
/// so previews render with full SAP Fundamental Styles Horizon CSS & Vue island chrome without
/// spawning Hugo or mounting the 248 MB `hugo/static` scaffold. Falls back cleanly to
/// `render_standalone_preview_html` when no `__shell__` is available (e.g. offline unit tests).
pub struct NativePreviewRenderer {
    store: Option<Arc<dyn SageStore>>,
    shell_cache: RwLock<Option<(Instant, Arc<ParsedShell>)>>,
}

impl Default for NativePreviewRenderer {
    fn default() -> Self {
        Self::standalone()
    }
}

impl NativePreviewRenderer {
    /// Standalone renderer without HANA `__shell__` lookup (offline tests).
    #[must_use]
    pub fn standalone() -> Self {
        Self {
            store: None,
            shell_cache: RwLock::new(None),
        }
    }

    /// HANA-backed renderer that splices previews into the active `__shell__` chrome (5-min cache).
    #[must_use]
    pub fn with_store(store: Arc<dyn SageStore>) -> Self {
        Self {
            store: Some(store),
            shell_cache: RwLock::new(None),
        }
    }

    async fn cached_shell(&self) -> Option<Arc<ParsedShell>> {
        let store = self.store.as_ref()?;
        {
            let guard = self.shell_cache.read().await;
            if let Some((ts, ref shell)) = *guard
                && ts.elapsed() < SHELL_CACHE_TTL
            {
                return Some(shell.clone());
            }
        }
        match store.load_active_shell_html().await {
            Ok(Some(raw_html)) => match parse_shell(&raw_html) {
                Ok(parsed) => {
                    let arc = Arc::new(parsed);
                    let mut guard = self.shell_cache.write().await;
                    *guard = Some((Instant::now(), arc.clone()));
                    Some(arc)
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to parse active __shell__ for SAGE preview");
                    None
                }
            },
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(error = %err, "failed to load active __shell__ from HANA for SAGE preview");
                None
            }
        }
    }
}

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
            related_tutorials: Vec::new(),
        };
        let mut html = if let Some(shell) = self.cached_shell().await {
            render_tutorial_full_doc(&composed, &shell, &render_opts).full_html
        } else {
            render_standalone_preview_html(&composed, &render_opts)
        };

        // Mark preview mode & embed verbatim rules.vr source for PreviewAINotice (#655).
        if !html.contains(r#"data-preview="true""#)
            && let Some(pos) = html.find("<html")
            && let Some(end) = html[pos..].find('>')
        {
            html.insert_str(pos + end, r#" data-preview="true""#);
        }
        if let Some(ref vr) = input.rules_vr
            && !vr.trim().is_empty()
        {
            let safe_vr = vr.replace("</script>", "<\\/script>");
            let script_tag =
                format!(r#"<script id="rules-vr-source" type="text/plain">{safe_vr}</script>"#);
            if let Some(pos) = html.rfind("</body>") {
                html.insert_str(pos, &script_tag);
            } else {
                html.push_str(&script_tag);
            }
        }

        Ok(html)
    }
}

/// Escape an error into an HTTP 200 HTML error page matching `srv-sage/preview-renderer.js`.
pub fn render_error_html(message: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Preview Render Error</title></head><body><main class="sage-preview-error"><h1>Preview Render Error</h1><pre>{}</pre></main></body></html>"#,
        tutorials_renderer::escape_html(message),
    )
}
