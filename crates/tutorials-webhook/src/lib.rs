//! GitHub webhook/dispatch HMAC verifier, changed-slug classifier, and async
//! `raw.githubusercontent.com` tutorial source fetcher for `tutorials-publisher-rs`.
//!
//! # Modules
//! - [`signature`] — Constant-time `X-Hub-Signature-256` HMAC-SHA-256 verification and computation.
//! - [`payload`] — Parsers for GitHub `repository_dispatch` (`tutorial-updated`) and direct
//!   GitHub `push` webhook payloads into [`NormalizedDispatchEvent`].
//! - [`fetcher`] — Pure-Rust (`rustls`) [`GitHubSourceFetcher`] for `<slug>.md` and optional
//!   `rules.vr` with bounded concurrent batch execution.

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use thiserror::Error;

pub mod fetcher;
pub mod payload;
pub mod signature;

pub use fetcher::{
    ALLOWED_GITHUB_OWNER, DEFAULT_FETCH_TIMEOUT, DEFAULT_RAW_BASE_URL, FETCHER_USER_AGENT,
    FetchedTutorialSource, GitHubSourceFetcher, is_allowed_github_owner, is_allowed_prod_branch,
    is_contribution_repo, strip_contribution_suffix,
};
pub use payload::{
    MAX_SLUG_LEN, MAX_TARGETED_SLUGS, NormalizedDispatchEvent, RebuildScope,
    TUTORIAL_UPDATED_EVENT_TYPE, is_valid_tutorial_slug, parse_github_push_webhook,
    parse_repository_dispatch,
};
pub use signature::{
    GITHUB_SIGNATURE_PREFIX, compute_github_signature_256, verify_github_signature_256,
};

/// Default maximum delivery/signature keys retained in [`DeliveryReplayCache`].
pub const DEFAULT_REPLAY_CACHE_MAX_ENTRIES: usize = 4096;

/// Default replay-window TTL (24 hours).
pub const DEFAULT_REPLAY_CACHE_TTL: Duration = Duration::from_secs(24 * 3600);

/// Maximum accepted length of an `X-GitHub-Delivery` header value.
pub const MAX_DELIVERY_ID_LEN: usize = 128;

/// Returns `true` when `delivery_id` is a non-empty, printable ASCII token (`1..=128` bytes).
#[must_use]
pub fn is_valid_delivery_id(delivery_id: &str) -> bool {
    let trimmed = delivery_id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_DELIVERY_ID_LEN
        && trimmed
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !b.is_ascii_whitespace())
}

#[derive(Debug, Default)]
struct ReplayState {
    order: VecDeque<(String, Instant)>,
    active: HashSet<String>,
}

/// Bounded in-memory replay cache guarding webhook push/dispatch handlers against
/// duplicate `X-GitHub-Delivery` IDs and replayed signed payloads.
#[derive(Debug)]
pub struct DeliveryReplayCache {
    max_entries: usize,
    ttl: Duration,
    state: Mutex<ReplayState>,
}

impl Default for DeliveryReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CACHE_MAX_ENTRIES, DEFAULT_REPLAY_CACHE_TTL)
    }
}

impl DeliveryReplayCache {
    /// Create a bounded replay cache with `max_entries` capacity and `ttl` retention.
    #[must_use]
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            state: Mutex::new(ReplayState::default()),
        }
    }

    /// Atomically check whether `key` was already recorded within `ttl`, inserting it when fresh.
    ///
    /// Returns `true` when `key` is fresh (allowed), or `false` when `key` is a replay.
    #[must_use]
    pub fn check_and_record(&self, key: &str) -> bool {
        let normalized = key.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        while let Some((_, recorded_at)) = guard.order.front() {
            if now.saturating_duration_since(*recorded_at) >= self.ttl {
                if let Some((expired_key, _)) = guard.order.pop_front() {
                    guard.active.remove(&expired_key);
                }
            } else {
                break;
            }
        }

        if guard.active.contains(&normalized) {
            return false;
        }

        while guard.order.len() >= self.max_entries {
            if let Some((evicted_key, _)) = guard.order.pop_front() {
                guard.active.remove(&evicted_key);
            }
        }

        guard.active.insert(normalized.clone());
        guard.order.push_back((normalized, now));
        true
    }
}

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
