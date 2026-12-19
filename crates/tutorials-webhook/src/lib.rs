//! GitHub webhook/dispatch HMAC verifier, changed-slug classifier, and async
//! `raw.githubusercontent.com` tutorial source fetcher for `tutorials-publisher-rs`.
//!
//! # Modules
//! - [`signature`] — Constant-time `X-Hub-Signature-256` HMAC-SHA-256 verification and computation.
//! - [`payload`] — Parsers for GitHub `repository_dispatch` (`tutorial-updated`) and direct
//!   GitHub `push` webhook payloads into [`NormalizedDispatchEvent`].
//! - [`fetcher`] — Pure-Rust (`rustls`) [`GitHubSourceFetcher`] for `<slug>.md` and optional
//!   `rules.vr` with bounded concurrent batch execution.

use thiserror::Error;

pub mod fetcher;
pub mod payload;
pub mod signature;

pub use fetcher::{
    DEFAULT_FETCH_TIMEOUT, DEFAULT_RAW_BASE_URL, FETCHER_USER_AGENT, FetchedTutorialSource,
    GitHubSourceFetcher,
};
pub use payload::{
    MAX_SLUG_LEN, MAX_TARGETED_SLUGS, NormalizedDispatchEvent, RebuildScope,
    TUTORIAL_UPDATED_EVENT_TYPE, is_valid_tutorial_slug, parse_github_push_webhook,
    parse_repository_dispatch,
};
pub use signature::{
    GITHUB_SIGNATURE_PREFIX, compute_github_signature_256, verify_github_signature_256,
};

/// Errors returned by webhook payload parsing and GitHub tutorial source fetching.
#[derive(Debug, Error)]
pub enum WebhookError {
    /// Failed to parse the raw webhook body as JSON.
    #[error("invalid webhook JSON payload: {0}")]
    InvalidJson(#[from] serde_json::Error),

    /// Semantically invalid webhook payload or non-UTF-8 source response.
    #[error("invalid webhook payload: {0}")]
    InvalidPayload(String),

    /// Received a `repository_dispatch` payload with an unexpected `event_type`.
    #[error("unsupported repository_dispatch event_type: {0}")]
    UnsupportedEventType(String),

    /// Caller supplied an invalid tutorial slug.
    #[error("invalid tutorial slug: {0}")]
    InvalidSlug(String),

    /// Caller supplied an invalid GitHub repository name or branch reference.
    #[error("invalid repository or branch: {0}")]
    InvalidRepository(String),

    /// Requested tutorial markdown file was not found (HTTP 404).
    #[error("tutorial source not found: {slug} in {repository}@{branch}")]
    NotFound {
        /// GitHub repository full name (`owner/repo`).
        repository: String,
        /// Branch name.
        branch: String,
        /// Tutorial slug.
        slug: String,
    },

    /// GitHub returned an unexpected non-2xx HTTP status code.
    #[error("GitHub raw fetch failed with HTTP {status} for {url}")]
    HttpStatus {
        /// HTTP status code returned by GitHub.
        status: u16,
        /// Request URL that failed.
        url: String,
    },

    /// Underlying HTTP client or transport error.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Failed to resolve a GitHub Bearer token from [`tutorials_images::GitHubTokenProvider`].
    #[error("GitHub authentication error: {0}")]
    GitHubAuth(#[from] tutorials_images::GitHubAuthError),
}
