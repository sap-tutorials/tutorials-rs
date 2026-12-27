//! Async pure-Rust fetcher for tutorial markdown (`<slug>.md`) and optional `rules.vr`
//! from `raw.githubusercontent.com` (or a configurable mock base URL).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, ETAG};
use reqwest::{Client, StatusCode};
use sap_btp_env::ensure_rustls_ring_provider;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;
use tutorials_images::GitHubTokenProvider;

use crate::WebhookError;
use crate::payload::is_valid_tutorial_slug;

/// Default GitHub raw content base URL.
pub const DEFAULT_RAW_BASE_URL: &str = "https://raw.githubusercontent.com";

/// User-Agent header sent on all GitHub raw fetches.
pub const FETCHER_USER_AGENT: &str = "tutorials-publisher-rs";

/// Default per-request HTTP timeout.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Required GitHub organization owner for all tutorial source repositories.
pub const ALLOWED_GITHUB_OWNER: &str = "sap-tutorials";

const CONTRIBUTION_SUFFIX: &str = "-Contribution";
const CONTRIBUTION_SUFFIX_LOWER: &str = "-contribution";

/// Returns `true` when `repo` (either `owner/repo` or bare `repo`) ends with `-Contribution`
/// (matched case-insensitively).
#[must_use]
pub fn is_contribution_repo(repo: &str) -> bool {
    repo.trim()
        .to_ascii_lowercase()
        .ends_with(CONTRIBUTION_SUFFIX_LOWER)
}

/// Strip a trailing `-Contribution` suffix (case-insensitive) from `repo_name` if present.
#[must_use]
pub fn strip_contribution_suffix(repo_name: &str) -> &str {
    let trimmed = repo_name.trim();
    if is_contribution_repo(trimmed) {
        &trimmed[..trimmed.len() - CONTRIBUTION_SUFFIX_LOWER.len()]
    } else {
        trimmed
    }
}

/// Returns `true` when `repo_full_name` is a syntactically valid `owner/repo` owned by
/// [`ALLOWED_GITHUB_OWNER`] (`sap-tutorials`, case-insensitive).
#[must_use]
pub fn is_allowed_github_owner(repo_full_name: &str) -> bool {
    let repo = repo_full_name.trim();
    is_valid_repo_full_name(repo)
        && repo
            .split_once('/')
            .is_some_and(|(owner, _)| owner.eq_ignore_ascii_case(ALLOWED_GITHUB_OWNER))
}

/// Returns `true` when `branch` is an allowed repository default branch (`main` or `master`)
/// for public `prod` publishes.
#[must_use]
pub fn is_allowed_prod_branch(branch: &str) -> bool {
    matches!(branch.trim(), "main" | "master")
}

/// Tutorial source files fetched from GitHub for a single slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchedTutorialSource {
    /// Tutorial slug (validated lowercase `[a-z0-9][a-z0-9-]*`).
    pub slug: String,
    /// Repository full name (`owner/repo`).
    pub repository: String,
    /// Branch name from which the tutorial was fetched.
    pub branch: String,
    /// Raw UTF-8 markdown contents of `tutorials/<slug>/<slug>.md`.
    pub markdown: String,
    /// Lowercase hex SHA-256 digest of the raw markdown bytes.
    pub markdown_sha256: String,
    /// Optional `rules.vr` quiz/validation file contents (`None` if 404).
    pub rules_vr: Option<String>,
    /// Optional HTTP `ETag` header returned with `<slug>.md`.
    pub etag: Option<String>,
}

/// Pure-Rust (`rustls`) async fetcher for tutorial source files from GitHub raw URLs.
#[derive(Clone)]
pub struct GitHubSourceFetcher {
    http: Client,
    token_provider: Arc<GitHubTokenProvider>,
    raw_base_url: String,
}

impl std::fmt::Debug for GitHubSourceFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubSourceFetcher")
            .field("raw_base_url", &self.raw_base_url)
            .field("token_provider", &self.token_provider)
            .finish_non_exhaustive()
    }
}

impl GitHubSourceFetcher {
    /// Create a [`GitHubSourceFetcher`] targeting [`DEFAULT_RAW_BASE_URL`] with the default 30s timeout.
    pub fn new(token_provider: Arc<GitHubTokenProvider>) -> Result<Self, WebhookError> {
        Self::with_config(token_provider, DEFAULT_RAW_BASE_URL, DEFAULT_FETCH_TIMEOUT)
    }

    /// Create a [`GitHubSourceFetcher`] with a custom `raw_base_url` (e.g. a `wiremock` server URI).
    pub fn with_raw_base_url(
        token_provider: Arc<GitHubTokenProvider>,
        raw_base_url: impl Into<String>,
    ) -> Result<Self, WebhookError> {
        Self::with_config(token_provider, raw_base_url, DEFAULT_FETCH_TIMEOUT)
    }

    /// Create a [`GitHubSourceFetcher`] with a custom `raw_base_url` and HTTP request timeout.
    pub fn with_config(
        token_provider: Arc<GitHubTokenProvider>,
        raw_base_url: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, WebhookError> {
        ensure_rustls_ring_provider();
        let http = Client::builder()
            .use_rustls_tls()
            .user_agent(FETCHER_USER_AGENT)
            .timeout(timeout)
            .build()?;

        let raw_base = raw_base_url.into();
        let trimmed = raw_base.trim().trim_end_matches('/');
        let normalized_base = if trimmed.is_empty() {
            DEFAULT_RAW_BASE_URL.to_string()
        } else {
            trimmed.to_string()
        };

        Ok(Self {
            http,
            token_provider,
            raw_base_url: normalized_base,
        })
    }

    /// Return the configured raw content base URL (without trailing slash).
    #[must_use]
    pub fn raw_base_url(&self) -> &str {
        &self.raw_base_url
    }

    /// Fetch `tutorials/<slug>/<slug>.md` and optional `rules.vr` for a single tutorial slug.
    ///
    /// - Sends `Authorization: Bearer <token>` when [`GitHubTokenProvider`] yields a token.
    /// - Returns [`WebhookError::NotFound`] if `<slug>.md` returns HTTP 404.
    /// - Computes lowercase hex SHA-256 of the raw markdown bytes (`markdown_sha256`).
    /// - Fetches `rules.vr`:
    ///   - When `single_repo_rules == true`: tries `{repo_full_name}` first, then falls back to
    ///     `{repo_full_name}-Contribution` (if `repo_full_name` does not already end with
    ///     `-Contribution`).
    ///   - When `single_repo_rules == false`: tries `{repo_full_name}-Contribution` (or
    ///     `{repo_full_name}` if it already ends with `-Contribution`).
    ///   - HTTP 404 for `rules.vr` cleanly yields `Ok(None)`.
    pub async fn fetch_tutorial_source(
        &self,
        repo_full_name: &str,
        branch: &str,
        slug: &str,
        single_repo_rules: bool,
    ) -> Result<FetchedTutorialSource, WebhookError> {
        let repo = repo_full_name.trim();
        let branch = branch.trim();
        let slug = slug.trim();

        if !is_allowed_github_owner(repo) {
            return Err(WebhookError::InvalidRepository(repo.to_string()));
        }
        if !is_valid_branch_name(branch) {
            return Err(WebhookError::InvalidRepository(branch.to_string()));
        }
        if !is_valid_tutorial_slug(slug) {
            return Err(WebhookError::InvalidSlug(slug.to_string()));
        }

        let token = self.token_provider.get_token().await?;
        let bearer = token.as_ref().map(|t| format!("Bearer {}", t.expose()));

        let md_url = format!(
            "{}/{repo}/{branch}/tutorials/{slug}/{slug}.md",
            self.raw_base_url
        );
        debug!(url = %md_url, slug, repo, branch, "fetching tutorial markdown");

        let md_resp = self.send_get(&md_url, bearer.as_deref()).await?;
        let status = md_resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(WebhookError::NotFound {
                repository: repo.to_string(),
                branch: branch.to_string(),
                slug: slug.to_string(),
            });
        }
        if !status.is_success() {
            return Err(WebhookError::HttpStatus {
                status: status.as_u16(),
                url: md_url,
            });
        }

        let etag = md_resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let raw_bytes = md_resp.bytes().await?;
        let markdown_sha256 = sha256_hex(&raw_bytes);
        let markdown = String::from_utf8(raw_bytes.to_vec()).map_err(|e| {
            WebhookError::InvalidPayload(format!("tutorial markdown is not valid UTF-8: {e}"))
        })?;

        let rules_vr = self
            .fetch_rules_vr(repo, branch, slug, single_repo_rules, bearer.as_deref())
            .await?;

        Ok(FetchedTutorialSource {
            slug: slug.to_string(),
            repository: repo.to_string(),
            branch: branch.to_string(),
            markdown,
            markdown_sha256,
            rules_vr,
            etag,
        })
    }

    /// Fetch multiple tutorial slugs concurrently with bounded parallelism via [`tokio::sync::Semaphore`].
    ///
    /// Preserves the input order of `slugs` in the returned vector. Any `concurrency == 0` is
    /// clamped to `1`.
    pub async fn fetch_batch(
        &self,
        repo_full_name: &str,
        branch: &str,
        slugs: &[String],
        single_repo_rules: bool,
        concurrency: usize,
    ) -> Vec<Result<FetchedTutorialSource, (String, WebhookError)>> {
        if slugs.is_empty() {
            return Vec::new();
        }

        let sem = Arc::new(Semaphore::new(concurrency.max(1)));
        let mut join_set = JoinSet::new();

        for (idx, slug) in slugs.iter().enumerate() {
            let fetcher = self.clone();
            let repo = repo_full_name.to_string();
            let br = branch.to_string();
            let sl = slug.clone();
            let permit_sem = Arc::clone(&sem);

            join_set.spawn(async move {
                let _permit = permit_sem
                    .acquire_owned()
                    .await
                    .expect("batch semaphore is never closed");
                let outcome = fetcher
                    .fetch_tutorial_source(&repo, &br, &sl, single_repo_rules)
                    .await
                    .map_err(|err| (sl, err));
                (idx, outcome)
            });
        }

        let mut ordered: Vec<Option<Result<FetchedTutorialSource, (String, WebhookError)>>> =
            (0..slugs.len()).map(|_| None).collect();

        while let Some(joined) = join_set.join_next().await {
            if let Ok((idx, outcome)) = joined {
                ordered[idx] = Some(outcome);
            }
        }

        ordered.into_iter().flatten().collect()
    }

    async fn fetch_rules_vr(
        &self,
        repo: &str,
        branch: &str,
        slug: &str,
        single_repo_rules: bool,
        bearer: Option<&str>,
    ) -> Result<Option<String>, WebhookError> {
        let already_contribution = is_contribution_repo(repo);
        let contrib_repo = if already_contribution {
            repo.to_string()
        } else {
            format!("{repo}{CONTRIBUTION_SUFFIX}")
        };

        if single_repo_rules {
            if let Some(rules) = self
                .try_fetch_optional_text(repo, branch, slug, "rules.vr", bearer)
                .await?
            {
                return Ok(Some(rules));
            }
            if already_contribution {
                return Ok(None);
            }
            self.try_fetch_optional_text(&contrib_repo, branch, slug, "rules.vr", bearer)
                .await
        } else {
            self.try_fetch_optional_text(&contrib_repo, branch, slug, "rules.vr", bearer)
                .await
        }
    }

    async fn try_fetch_optional_text(
        &self,
        repo: &str,
        branch: &str,
        slug: &str,
        filename: &str,
        bearer: Option<&str>,
    ) -> Result<Option<String>, WebhookError> {
        let url = format!(
            "{}/{repo}/{branch}/tutorials/{slug}/{filename}",
            self.raw_base_url
        );
        debug!(url = %url, slug, repo, branch, "fetching optional tutorial file");

        let resp = self.send_get(&url, bearer).await?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(WebhookError::HttpStatus {
                status: status.as_u16(),
                url,
            });
        }

        let raw_bytes = resp.bytes().await?;
        let text = String::from_utf8(raw_bytes.to_vec()).map_err(|e| {
            WebhookError::InvalidPayload(format!("{filename} is not valid UTF-8: {e}"))
        })?;
        Ok(Some(text))
    }

    async fn send_get(
        &self,
        url: &str,
        bearer: Option<&str>,
    ) -> Result<reqwest::Response, WebhookError> {
        let mut req = self.http.get(url);
        if let Some(auth_value) = bearer {
            req = req.header(AUTHORIZATION, auth_value);
        }
        Ok(req.send().await?)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn is_valid_repo_full_name(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/') {
        return false;
    }
    is_safe_repo_segment(owner) && is_safe_repo_segment(name)
}

fn is_safe_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_branch_name(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && !branch.contains('\\')
        && !branch.contains('?')
        && !branch.contains('#')
        && !branch.contains('%')
        && branch
            .bytes()
            .all(|b| !b.is_ascii_whitespace() && b >= 0x21)
}

#[cfg(test)]
mod tests {
    use sap_btp_env::SecretString;
    use tutorials_images::GitHubAuth;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn anon_provider() -> Arc<GitHubTokenProvider> {
        Arc::new(GitHubTokenProvider::new(GitHubAuth::Anonymous).expect("anon provider"))
    }

    fn static_token_provider(tok: &str) -> Arc<GitHubTokenProvider> {
        Arc::new(
            GitHubTokenProvider::new(GitHubAuth::StaticToken(SecretString::new(tok)))
                .expect("static provider"),
        )
    }

    #[tokio::test]
    async fn fetches_markdown_and_single_repo_rules_vr_with_bearer_and_etag() {
        let server = MockServer::start().await;
        let md_body = "---\ntitle: CAP Start\n---\n### Step 1\nHello CAP!\n";
        let rules_body = "[VALIDATE_1]\n###Rule\nsingle-choice\n";

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/btp-dev-guidance/main/tutorials/cap-start/cap-start.md",
            ))
            .and(header("User-Agent", "tutorials-publisher-rs"))
            .and(header("Authorization", "Bearer ghp_test_token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"etag-123\"")
                    .set_body_string(md_body),
            )
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/btp-dev-guidance/main/tutorials/cap-start/rules.vr",
            ))
            .and(header("Authorization", "Bearer ghp_test_token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(rules_body))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(
            static_token_provider("ghp_test_token"),
            server.uri(),
        )
        .expect("build fetcher");

        let fetched = fetcher
            .fetch_tutorial_source("sap-tutorials/btp-dev-guidance", "main", "cap-start", true)
            .await
            .expect("fetch ok");

        assert_eq!(fetched.slug, "cap-start");
        assert_eq!(fetched.repository, "sap-tutorials/btp-dev-guidance");
        assert_eq!(fetched.branch, "main");
        assert_eq!(fetched.markdown, md_body);
        assert_eq!(fetched.markdown_sha256, sha256_hex(md_body.as_bytes()));
        assert_eq!(fetched.markdown_sha256.len(), 64);
        assert_eq!(fetched.rules_vr.as_deref(), Some(rules_body));
        assert_eq!(fetched.etag.as_deref(), Some("\"etag-123\""));
    }

    #[tokio::test]
    async fn single_repo_rules_falls_back_to_contribution_repo_on_404() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials/master/tutorials/my-tut/my-tut.md",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("# My Tutorial"))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials/master/tutorials/my-tut/rules.vr",
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials-Contribution/master/tutorials/my-tut/rules.vr",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("[VALIDATE_1]\n"))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), server.uri())
            .expect("build fetcher");

        let fetched = fetcher
            .fetch_tutorial_source("sap-tutorials/Tutorials", "master", "my-tut", true)
            .await
            .expect("fetch ok");

        assert_eq!(fetched.rules_vr.as_deref(), Some("[VALIDATE_1]\n"));
    }

    #[tokio::test]
    async fn non_single_repo_fetches_rules_only_from_contribution_repo_and_handles_missing() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials/master/tutorials/no-quiz/no-quiz.md",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("# No Quiz"))
            .expect(1)
            .mount(&server)
            .await;

        // Public repo rules.vr should NOT be requested when single_repo_rules == false
        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials/master/tutorials/no-quiz/rules.vr",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("SHOULD NOT BE HIT"))
            .expect(0)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials-Contribution/master/tutorials/no-quiz/rules.vr",
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), server.uri())
            .expect("build fetcher");

        let fetched = fetcher
            .fetch_tutorial_source("sap-tutorials/Tutorials", "master", "no-quiz", false)
            .await
            .expect("fetch ok");

        assert!(fetched.rules_vr.is_none());
    }

    #[tokio::test]
    async fn contribution_repo_input_does_not_double_append_suffix() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials-Contribution/master/tutorials/qa-tut/qa-tut.md",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("# QA"))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials-Contribution/master/tutorials/qa-tut/rules.vr",
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), server.uri())
            .expect("build fetcher");

        let fetched = fetcher
            .fetch_tutorial_source(
                "sap-tutorials/Tutorials-Contribution",
                "master",
                "qa-tut",
                true,
            )
            .await
            .expect("fetch ok");

        assert!(fetched.rules_vr.is_none());
    }

    #[tokio::test]
    async fn returns_not_found_when_markdown_404s() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/sap-tutorials/Tutorials/master/tutorials/missing-tut/missing-tut.md",
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), server.uri())
            .expect("build fetcher");

        let err = fetcher
            .fetch_tutorial_source("sap-tutorials/Tutorials", "master", "missing-tut", false)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            WebhookError::NotFound {
                ref slug,
                ref repository,
                ref branch
            } if slug == "missing-tut" && repository == "sap-tutorials/Tutorials" && branch == "master"
        ));
    }

    #[tokio::test]
    async fn batch_fetch_runs_concurrently_preserves_order_and_isolates_errors() {
        let server = MockServer::start().await;

        for slug in ["alpha", "gamma"] {
            Mock::given(method("GET"))
                .and(path(format!(
                    "/sap-tutorials/repo/main/tutorials/{slug}/{slug}.md"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_string(format!("# {slug}")))
                .expect(1)
                .mount(&server)
                .await;

            Mock::given(method("GET"))
                .and(path(format!(
                    "/sap-tutorials/repo/main/tutorials/{slug}/rules.vr"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_string(format!("vr-{slug}")))
                .expect(1)
                .mount(&server)
                .await;
        }

        Mock::given(method("GET"))
            .and(path("/sap-tutorials/repo/main/tutorials/beta/beta.md"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), server.uri())
            .expect("build fetcher");

        let slugs = vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()];
        let results = fetcher
            .fetch_batch("sap-tutorials/repo", "main", &slugs, true, 2)
            .await;

        assert_eq!(results.len(), 3);
        let alpha = results[0].as_ref().expect("alpha ok");
        assert_eq!(alpha.slug, "alpha");
        assert_eq!(alpha.markdown, "# alpha");
        assert_eq!(alpha.rules_vr.as_deref(), Some("vr-alpha"));

        let (failed_slug, beta_err) = results[1].as_ref().expect_err("beta should fail");
        assert_eq!(failed_slug, "beta");
        assert!(matches!(beta_err, WebhookError::NotFound { .. }));

        let gamma = results[2].as_ref().expect("gamma ok");
        assert_eq!(gamma.slug, "gamma");
        assert_eq!(gamma.markdown, "# gamma");
        assert_eq!(gamma.rules_vr.as_deref(), Some("vr-gamma"));
    }

    #[tokio::test]
    async fn rejects_invalid_slug_and_repo_inputs_before_http() {
        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), "http://127.0.0.1:1")
            .expect("build fetcher");

        let err_slug = fetcher
            .fetch_tutorial_source("sap-tutorials/repo", "main", "../secret", true)
            .await
            .unwrap_err();
        assert!(matches!(err_slug, WebhookError::InvalidSlug(_)));

        let err_repo = fetcher
            .fetch_tutorial_source("not-a-repo", "main", "good-slug", true)
            .await
            .unwrap_err();
        assert!(matches!(err_repo, WebhookError::InvalidRepository(_)));

        let err_branch = fetcher
            .fetch_tutorial_source("sap-tutorials/repo", "../bad", "good-slug", true)
            .await
            .unwrap_err();
        assert!(matches!(err_branch, WebhookError::InvalidRepository(_)));
    }

    #[tokio::test]
    async fn propagates_http_500_on_markdown_and_rules_vr_and_clamps_zero_concurrency() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/sap-tutorials/repo/main/tutorials/err-md/err-md.md"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/sap-tutorials/repo/main/tutorials/err-vr/err-vr.md"))
            .respond_with(ResponseTemplate::new(200).set_body_string("# ok"))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/sap-tutorials/repo/main/tutorials/err-vr/rules.vr"))
            .respond_with(ResponseTemplate::new(502))
            .expect(1)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(anon_provider(), server.uri())
            .expect("build fetcher");

        assert!(
            fetcher
                .fetch_batch("sap-tutorials/repo", "main", &[], true, 0)
                .await
                .is_empty()
        );

        let batch = fetcher
            .fetch_batch(
                "sap-tutorials/repo",
                "main",
                &["err-md".to_string(), "err-vr".to_string()],
                true,
                0,
            )
            .await;
        assert_eq!(batch.len(), 2);
        assert!(matches!(
            &batch[0],
            Err((slug, WebhookError::HttpStatus { status: 500, .. })) if slug == "err-md"
        ));
        assert!(matches!(
            &batch[1],
            Err((slug, WebhookError::HttpStatus { status: 502, .. })) if slug == "err-vr"
        ));
    }

    #[tokio::test]
    async fn enforces_sap_tutorials_owner_case_insensitive_contribution_and_replay_cache() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let fetcher = GitHubSourceFetcher::with_raw_base_url(
            static_token_provider("ghp_must_never_leak"),
            server.uri(),
        )
        .expect("build fetcher");

        // Foreign GitHub org MUST be rejected before any HTTP request (never leaks server token!)
        for foreign in [
            "evil/Tutorials",
            "attacker-org/btp-foundation",
            "sap-tutorials-evil/x",
        ] {
            assert!(!is_allowed_github_owner(foreign));
            let err = fetcher
                .fetch_tutorial_source(foreign, "main", "cap-intro", true)
                .await
                .unwrap_err();
            assert!(matches!(err, WebhookError::InvalidRepository(_)));
        }

        assert!(is_allowed_github_owner("sap-tutorials/Tutorials"));
        assert!(is_allowed_github_owner("SAP-Tutorials/btp-foundation"));

        // Case-insensitive -Contribution detection + stripping
        assert!(is_contribution_repo("sap-tutorials/Tutorials-Contribution"));
        assert!(is_contribution_repo("sap-tutorials/Tutorials-CONTRIBUTION"));
        assert!(is_contribution_repo("sap-tutorials/abap-contribution"));
        assert!(!is_contribution_repo("sap-tutorials/Tutorials"));
        assert_eq!(
            strip_contribution_suffix("Tutorials-CONTRIBUTION"),
            "Tutorials"
        );

        // Default branch check for prod
        assert!(is_allowed_prod_branch("main"));
        assert!(is_allowed_prod_branch("master"));
        assert!(!is_allowed_prod_branch("feature/evil"));

        // Bounded DeliveryReplayCache
        let cache = crate::DeliveryReplayCache::new(2, Duration::from_secs(60));
        assert!(cache.check_and_record("delivery:d1"));
        assert!(!cache.check_and_record("delivery:D1"));
        assert!(cache.check_and_record("delivery:d2"));
        assert!(!cache.check_and_record("delivery:d2"));
        // Inserting d3 evicts oldest d1 when capacity == 2
        assert!(cache.check_and_record("delivery:d3"));
        assert!(cache.check_and_record("delivery:d1"));
    }
}
