//! Backpressure-safe `/preview/render` engine.
//!
//! Fixes the Node `srv-sage` pre-semaphore 50 MB memory-buffering bug by acquiring
//! the concurrency [`tokio::sync::Semaphore`] permit BEFORE reading the HTTP request
//! body stream! Waiting callers exert TCP backpressure and hold ~0 bytes of heap.

use async_trait::async_trait;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd, html};
use regex::Regex;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Preview render input matching `POST /preview/render` JSON (`{ markdown, rulesVr? }`).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewRenderInput {
    pub markdown: String,
    #[serde(default)]
    pub rules_vr: Option<String>,
}

/// Pluggable preview renderer (native pure-Rust renderer now; swappable to Track 1C `tutorials-renderer`).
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

static RE_FRONTMATTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^---\r?\n(.*?)\r?\n---\r?\n?").unwrap());
static RE_FM_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?im)^\s*title\s*:\s*["']?([^"'\r\n]+)["']?\s*$"#).unwrap());

/// Pure-Rust zero-Hugo tutorial preview renderer with raster data-URL support and SVG data-URL blocking.
pub struct NativePreviewRenderer;

#[async_trait]
impl PreviewRenderer for NativePreviewRenderer {
    async fn render(&self, input: &PreviewRenderInput) -> Result<String, String> {
        let raw = input.markdown.replace("\r\n", "\n");
        let (title, body_md) = match RE_FRONTMATTER.captures(&raw) {
            Some(caps) => {
                let fm = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let title = RE_FM_TITLE
                    .captures(fm)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().trim().to_owned())
                    .unwrap_or_else(|| "Tutorial Preview".to_owned());
                let full_len = caps.get(0).map(|m| m.end()).unwrap_or(0);
                (title, &raw[full_len..])
            }
            None => ("Tutorial Preview".to_owned(), raw.as_str()),
        };

        let mut opts = Options::empty();
        opts.insert(Options::ENABLE_TABLES);
        opts.insert(Options::ENABLE_STRIKETHROUGH);
        opts.insert(Options::ENABLE_TASKLISTS);

        // Filter events: escape raw HTML and block dangerous URL schemes (including SVG data URLs),
        // while permitting safe raster data URLs (`data:image/png|jpeg|jpg|gif|webp;base64,...`).
        let parser = Parser::new_ext(body_md, opts).map(|event| match event {
            Event::Html(h) | Event::InlineHtml(h) => Event::Text(h),
            Event::Start(Tag::Image {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                let safe_dest = if is_safe_preview_image_url(&dest_url) {
                    dest_url
                } else {
                    "".into()
                };
                Event::Start(Tag::Image {
                    link_type,
                    dest_url: safe_dest,
                    title,
                    id,
                })
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                let safe_dest = if is_safe_preview_link_url(&dest_url) {
                    dest_url
                } else {
                    "#".into()
                };
                Event::Start(Tag::Link {
                    link_type,
                    dest_url: safe_dest,
                    title,
                    id,
                })
            }
            Event::End(TagEnd::Image) => Event::End(TagEnd::Image),
            other => other,
        });

        let mut body_html = String::with_capacity(body_md.len() + 256);
        html::push_html(&mut body_html, parser);

        let rules_section = match input.rules_vr.as_deref().map(str::trim) {
            Some(rv) if !rv.is_empty() => {
                let parsed = tutorials_rules_vr::parse_rules_vr(rv);
                format!(
                    r#"<section class="sage-preview__rules" data-validation-count="{}" data-codecheck-count="{}"><h2>Validation Rules</h2><p>{} validation rule(s), {} code-check(s)</p></section>"#,
                    parsed.validations.len(),
                    parsed.code_checks.len(),
                    parsed.validations.len(),
                    parsed.code_checks.len(),
                )
            }
            _ => String::new(),
        };

        Ok(format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{}</title></head><body><main class="sage-preview" data-render-engine="tutorials-sage-rs"><h1>{}</h1>{}{}</main></body></html>"#,
            escape_html(&title),
            escape_html(&title),
            body_html,
            rules_section,
        ))
    }
}

/// Escape an error into an HTTP 200 HTML error page matching `srv-sage/preview-renderer.js`.
pub fn render_error_html(message: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Preview Render Error</title></head><body><main class="sage-preview-error"><h1>Preview Render Error</h1><pre>{}</pre></main></body></html>"#,
        escape_html(message),
    )
}

pub fn is_safe_preview_image_url(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with('/') {
        return true;
    }
    // Allow raster data URLs (PNG/JPEG/GIF/WebP), explicitly block SVG data URLs (XSS vector).
    if lower.starts_with("data:image/") {
        if lower.starts_with("data:image/svg") {
            return false;
        }
        return lower.starts_with("data:image/png;")
            || lower.starts_with("data:image/jpeg;")
            || lower.starts_with("data:image/jpg;")
            || lower.starts_with("data:image/gif;")
            || lower.starts_with("data:image/webp;");
    }
    // Relative asset paths without scheme
    !lower.contains(':')
}

fn is_safe_preview_link_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || lower.starts_with('#')
        || lower.starts_with('/')
        || !lower.contains(':')
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}
