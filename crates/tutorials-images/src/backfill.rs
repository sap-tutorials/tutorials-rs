//! Concurrent image backfill worker that fetches tutorial images (anonymous-first with
//! authenticated GitHub retry on 404/403) and pushes raw binary payloads to `POST /content/image`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::stream::{self, StreamExt};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Response, StatusCode};
use sap_btp_env::{SecretString, ensure_rustls_ring_provider};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, warn};
use url::Url;

use crate::extract::{ImageRef, MAX_IMAGE_BYTES, detect_image_mime, is_github_raw_url};
use crate::github_auth::{GitHubAuth, GitHubAuthError, GitHubTokenProvider};

/// Default number of concurrent fetch+ingest tasks (mirrors `scripts/backfill-images.ts`).
pub const DEFAULT_CONCURRENCY: usize = 12;

/// Default per-request HTTP timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// User-Agent header sent by [`BackfillWorker`].
pub const BACKFILL_USER_AGENT: &str = "tutorials-backfill";

/// Configuration for [`BackfillWorker`].
#[derive(Debug, Clone)]
pub struct BackfillConfig {
    /// Base URL of the `tutorials-srv` backend (e.g. `https://...cfapps.../`) without `/content/image`.
    pub target_ingest_base_url: String,
    /// `CONTENT_API_KEY` secret sent as `Authorization: Bearer <api_key>` to `POST /content/image`.
    pub api_key: SecretString,
    /// Maximum number of concurrent fetch+push operations (clamped to `>= 1`).
    pub concurrency: usize,
    /// When `true`, appends `&force=1` to bypass server-side SHA-256 unchanged deduplication.
    pub force: bool,
    /// When `true`, deduplicates and counts items without fetching or POSTing to `/content/image`.
    pub dry_run: bool,
    /// Per-request HTTP timeout in seconds.
    pub request_timeout_secs: u64,
    /// Maximum allowed image payload size in bytes (default: [`MAX_IMAGE_BYTES`], 25 MiB).
    pub max_image_bytes: usize,
}

impl BackfillConfig {
    /// Create a [`BackfillConfig`] with standard defaults (`concurrency = 12`, `timeout = 30s`,
    /// `max_image_bytes = 25 MiB`, `force = false`, `dry_run = false`).
    #[must_use]
    pub fn new(target_ingest_base_url: impl Into<String>, api_key: SecretString) -> Self {
        Self {
            target_ingest_base_url: target_ingest_base_url.into(),
            api_key,
            concurrency: DEFAULT_CONCURRENCY,
            force: false,
            dry_run: false,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            max_image_bytes: MAX_IMAGE_BYTES,
        }
    }
}

/// Summary of a [`BackfillWorker::backfill`] run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackfillSummary {
    /// Total number of unique `(slug, source_url)` items processed.
    pub total: usize,
    /// Number of images newly stored (or force-restored) on the ingest server.
    pub stored: usize,
    /// Number of images reported as `"unchanged"` by the ingest server.
    pub unchanged: usize,
    /// Number of images skipped because `dry_run` was enabled.
    pub skipped_dry_run: usize,
    /// Number of images that failed to fetch, validate, or ingest.
    pub failed: usize,
    /// Total elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Per-item error details (sorted deterministically by `(slug, source_url)`).
    pub errors: Vec<BackfillItemError>,
}

/// Failure record for an individual image in a [`BackfillSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackfillItemError {
    /// Tutorial slug associated with the failed image.
    pub slug: String,
    /// Source URL that failed.
    pub source_url: String,
    /// Human-readable reason describing the failure.
    pub reason: String,
}

/// Errors returned when constructing a [`BackfillWorker`].
#[derive(Debug, Error)]
pub enum BackfillError {
    /// Failed to construct the pure-Rust `reqwest` HTTP client.
    #[error("failed to build backfill HTTP client: {0}")]
    HttpClient(#[from] reqwest::Error),
    /// Failed to construct the underlying [`GitHubTokenProvider`].
    #[error("failed to build GitHub token provider: {0}")]
    GitHubAuth(#[from] GitHubAuthError),
}

#[derive(Deserialize)]
struct IngestResponseBody {
    #[serde(default)]
    action: Option<String>,
    #[serde(default, rename = "contentHash")]
    #[allow(dead_code)]
    content_hash: Option<String>,
}

enum ItemOutcome {
    Stored,
    Unchanged,
    Failed(BackfillItemError),
}

/// Async concurrent image backfill worker.
///
/// Fetches each image anonymously first, retries with a GitHub Bearer token only on HTTP 404/403
/// for GitHub raw URLs, validates payload size (streaming incrementally to prevent OOM on chunked
/// responses), and POSTs raw binary bytes to `POST {target_ingest_base_url}/content/image`.
#[derive(Clone)]
pub struct BackfillWorker {
    config: BackfillConfig,
    http: Client,
    token_provider: Arc<GitHubTokenProvider>,
    github_raw_base_url_override: Option<String>,
}

impl std::fmt::Debug for BackfillWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackfillWorker")
            .field("config", &self.config)
            .field("token_provider", &self.token_provider)
            .finish_non_exhaustive()
    }
}

impl BackfillWorker {
    /// Construct a [`BackfillWorker`] with a new [`GitHubTokenProvider`] for `auth`.
    pub fn new(config: BackfillConfig, auth: GitHubAuth) -> Result<Self, BackfillError> {
        let token_provider = Arc::new(GitHubTokenProvider::new(auth)?);
        Self::with_token_provider(config, token_provider)
    }

    /// Construct a [`BackfillWorker`] sharing an existing [`GitHubTokenProvider`].
    pub fn with_token_provider(
        config: BackfillConfig,
        token_provider: Arc<GitHubTokenProvider>,
    ) -> Result<Self, BackfillError> {
        ensure_rustls_ring_provider();
        let timeout = Duration::from_secs(config.request_timeout_secs.max(1));
        let http = Client::builder()
            .use_rustls_tls()
            .user_agent(BACKFILL_USER_AGENT)
            .timeout(timeout)
            .build()?;

        Ok(Self {
            config,
            http,
            token_provider,
            github_raw_base_url_override: None,
        })
    }

    /// Rewrite `https://raw.githubusercontent.com` and `https://github.com` fetches to an alternate
    /// base URL (such as a local `wiremock` server) while preserving the original canonical
    /// `source_url` for `is_github_raw_url` checks and the `u=` ingest query parameter.
    #[must_use]
    pub fn with_github_raw_base_url(mut self, base_url: impl Into<String>) -> Self {
        let trimmed = base_url.into().trim_end_matches('/').to_string();
        self.github_raw_base_url_override = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    /// Backfill all provided image references concurrently, returning a deterministic summary.
    ///
    /// Items are deduplicated by `(slug, source_url)` preserving first-seen order.
    pub async fn backfill(&self, items: Vec<ImageRef>) -> BackfillSummary {
        let started = Instant::now();

        let mut seen = HashSet::with_capacity(items.len());
        let mut deduped = Vec::with_capacity(items.len());
        for item in items {
            if seen.insert((item.slug.clone(), item.source_url.clone())) {
                deduped.push(item);
            }
        }

        let total = deduped.len();
        if self.config.dry_run {
            return BackfillSummary {
                total,
                stored: 0,
                unchanged: 0,
                skipped_dry_run: total,
                failed: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                errors: Vec::new(),
            };
        }

        let concurrency = self.config.concurrency.max(1);
        let outcomes: Vec<ItemOutcome> = stream::iter(deduped)
            .map(|item| self.process_item(item))
            .buffer_unordered(concurrency)
            .collect()
            .await;

        let mut summary = BackfillSummary {
            total,
            ..BackfillSummary::default()
        };

        for outcome in outcomes {
            match outcome {
                ItemOutcome::Stored => summary.stored += 1,
                ItemOutcome::Unchanged => summary.unchanged += 1,
                ItemOutcome::Failed(err) => {
                    summary.failed += 1;
                    summary.errors.push(err);
                }
            }
        }

        summary.errors.sort_by(|a, b| {
            a.slug
                .cmp(&b.slug)
                .then_with(|| a.source_url.cmp(&b.source_url))
        });
        summary.duration_ms = started.elapsed().as_millis() as u64;
        summary
    }

    async fn process_item(&self, item: ImageRef) -> ItemOutcome {
        let fetched = match self.fetch_image(&item.source_url).await {
            Ok(f) => f,
            Err(reason) => {
                warn!(
                    slug = %item.slug,
                    source_url = %item.source_url,
                    reason = %reason,
                    "image fetch failed"
                );
                return ItemOutcome::Failed(BackfillItemError {
                    slug: item.slug,
                    source_url: item.source_url,
                    reason,
                });
            }
        };

        match self
            .push_image(&item, fetched.bytes, &fetched.mime_type)
            .await
        {
            Ok(PushAction::Stored) => ItemOutcome::Stored,
            Ok(PushAction::Unchanged) => ItemOutcome::Unchanged,
            Err(reason) => {
                warn!(
                    slug = %item.slug,
                    source_url = %item.source_url,
                    reason = %reason,
                    "image ingest push failed"
                );
                ItemOutcome::Failed(BackfillItemError {
                    slug: item.slug,
                    source_url: item.source_url,
                    reason,
                })
            }
        }
    }

    fn effective_fetch_url(&self, source_url: &str) -> String {
        if let Some(ref base) = self.github_raw_base_url_override {
            if let Some(rest) = source_url.strip_prefix("https://raw.githubusercontent.com") {
                return format!("{base}{rest}");
            }
            if let Some(rest) = source_url.strip_prefix("https://github.com") {
                return format!("{base}{rest}");
            }
        }
        source_url.to_string()
    }

    async fn fetch_image(&self, source_url: &str) -> Result<FetchedImage, String> {
        let fetch_url = self.effective_fetch_url(source_url);

        let mut response = self
            .http
            .get(&fetch_url)
            .send()
            .await
            .map_err(|e| format!("fetch request error: {e}"))?;

        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
        ) && is_github_raw_url(source_url)
        {
            match self.token_provider.get_token().await {
                Ok(Some(token)) => {
                    debug!(
                        source_url,
                        status = response.status().as_u16(),
                        "anonymous GitHub raw fetch failed; retrying with Bearer token"
                    );
                    response = self
                        .http
                        .get(&fetch_url)
                        .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
                        .send()
                        .await
                        .map_err(|e| format!("authenticated fetch request error: {e}"))?;
                }
                Ok(None) => {}
                Err(err) => {
                    return Err(format!(
                        "fetch HTTP {} and GitHub token error: {err}",
                        response.status().as_u16()
                    ));
                }
            }
        }

        if !response.status().is_success() {
            return Err(format!("fetch HTTP {}", response.status().as_u16()));
        }

        let header_ct = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let bytes = read_bounded_body(response, self.config.max_image_bytes).await?;
        if bytes.is_empty() {
            return Err("empty image body".to_string());
        }

        let mime_type = detect_image_mime(header_ct.as_deref(), source_url);
        Ok(FetchedImage { bytes, mime_type })
    }

    async fn push_image(
        &self,
        item: &ImageRef,
        bytes: Bytes,
        mime_type: &str,
    ) -> Result<PushAction, String> {
        let base = self.config.target_ingest_base_url.trim_end_matches('/');
        let mut ingest_url = Url::parse(&format!("{base}/content/image"))
            .map_err(|e| format!("invalid target_ingest_base_url: {e}"))?;
        {
            let mut pairs = ingest_url.query_pairs_mut();
            pairs.append_pair("u", &item.source_url);
            pairs.append_pair("slug", &item.slug);
            if self.config.force {
                pairs.append_pair("force", "1");
            }
        }

        let response = self
            .http
            .post(ingest_url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", self.config.api_key.expose()),
            )
            .header(CONTENT_TYPE, mime_type)
            .body(bytes)
            .send()
            .await
            .map_err(|e| format!("ingest request error: {e}"))?;

        if !response.status().is_success() {
            return Err(format!("ingest HTTP {}", response.status().as_u16()));
        }

        let parsed = response.json::<IngestResponseBody>().await.ok();
        match parsed.and_then(|p| p.action).as_deref() {
            Some("unchanged") => Ok(PushAction::Unchanged),
            _ => Ok(PushAction::Stored),
        }
    }
}

struct FetchedImage {
    bytes: Bytes,
    mime_type: String,
}

enum PushAction {
    Stored,
    Unchanged,
}

async fn read_bounded_body(mut response: Response, max_bytes: usize) -> Result<Bytes, String> {
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(format!(
            "image exceeds max size ({len} bytes > {max_bytes} bytes)"
        ));
    }

    let initial_cap = response
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .map_or(0, |l| l.min(max_bytes));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed reading image body: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("image exceeds max size (> {max_bytes} bytes)"));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(Bytes::from(buf))
}
