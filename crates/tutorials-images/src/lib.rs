//! Async GitHub image fetcher (anonymous-first + GitHub App JWT) and raw-binary image backfill
//! worker for SAP Developers Tutorials (`developers.sap.com`).
//!
//! # Modules
//! - [`extract`] — `/img-cdn?u=...` URL extraction from rendered tutorial HTML, GitHub raw URL
//!   detection, MIME type resolution, and channel classification.
//! - [`github_auth`] — [`GitHubAuth`] enum and [`GitHubTokenProvider`] with cached RS256 GitHub
//!   App installation token exchange.
//! - [`backfill`] — [`BackfillWorker`] concurrent fetcher and raw-binary pusher to
//!   `POST /content/image`.

pub mod backfill;
pub mod extract;
pub mod github_auth;

pub use backfill::{
    BACKFILL_USER_AGENT, BackfillConfig, BackfillError, BackfillItemError, BackfillSummary,
    BackfillWorker, DEFAULT_CONCURRENCY, DEFAULT_REQUEST_TIMEOUT_SECS,
};
pub use extract::{
    ImageRef, MAX_IMAGE_BYTES, channel_for, detect_image_mime, extract_img_cdn_urls,
    is_github_raw_url, is_safe_image_mime,
};
pub use github_auth::{
    DEFAULT_AUTH_HTTP_TIMEOUT, DEFAULT_GITHUB_API_BASE_URL, DEFAULT_TOKEN_CACHE_TTL,
    GITHUB_AUTH_USER_AGENT, GitHubAuth, GitHubAuthError, GitHubTokenProvider,
};
