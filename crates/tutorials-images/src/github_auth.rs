//! GitHub authentication and cached GitHub App installation token minting.
//!
//! Supports three modes:
//! - [`GitHubAuth::Anonymous`] — no credentials (public repositories only).
//! - [`GitHubAuth::StaticToken`] — static PAT / fine-grained token wrapped in [`SecretString`].
//! - [`GitHubAuth::GitHubApp`] — RS256 App JWT signed with `jsonwebtoken` and exchanged for
//!   a cached installation access token via `moka::future::Cache` (default TTL 50 minutes).

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use moka::future::Cache;
use reqwest::Client;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use sap_btp_env::{SecretString, ensure_rustls_ring_provider};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::debug;

/// Default GitHub REST API base URL.
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";

/// Default cache TTL for GitHub App installation tokens (50 minutes; tokens live 60 minutes).
pub const DEFAULT_TOKEN_CACHE_TTL: Duration = Duration::from_secs(50 * 60);

/// Default HTTP timeout for GitHub App token exchange requests.
pub const DEFAULT_AUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// User-Agent header sent when exchanging GitHub App JWTs for installation tokens.
pub const GITHUB_AUTH_USER_AGENT: &str = "tutorials-publisher-rs";

const GITHUB_ACCEPT_HEADER: &str = "application/vnd.github+json";
const GITHUB_API_VERSION_HEADER: &str = "X-GitHub-Api-Version";
const GITHUB_API_VERSION_VALUE: &str = "2022-11-28";

/// GitHub authentication configuration for private repository image fetches.
///
/// All secret fields use [`sap_btp_env::SecretString`] so tokens and private keys are redacted
/// in `Debug` output and zeroized on drop.
#[derive(Debug, Clone)]
pub enum GitHubAuth {
    /// No GitHub credentials — anonymous fetches only.
    Anonymous,
    /// Static GitHub personal access token or pre-minted installation token.
    StaticToken(SecretString),
    /// GitHub App credentials used to mint RS256 JWTs and exchange installation access tokens.
    GitHubApp {
        /// Numeric GitHub App ID (JWT `iss` claim).
        app_id: String,
        /// Numeric GitHub App installation ID.
        installation_id: String,
        /// RSA private key in PKCS#1 or PKCS#8 PEM format.
        private_key_pem: SecretString,
        /// GitHub REST API base URL (e.g. `https://api.github.com`).
        api_base_url: String,
    },
}

/// Errors returned while minting or exchanging GitHub authentication tokens.
#[derive(Debug, Clone, Error)]
pub enum GitHubAuthError {
    /// Required GitHub App configuration values were missing or invalid.
    #[error("invalid GitHub App configuration: {0}")]
    InvalidConfiguration(String),
    /// Failed to parse the configured RSA private key PEM.
    #[error("invalid GitHub App RSA private key: {0}")]
    InvalidPrivateKey(String),
    /// Failed to sign the RS256 GitHub App JWT.
    #[error("failed to sign GitHub App JWT: {0}")]
    JwtSign(String),
    /// Failed to construct or execute an HTTP request against the GitHub API.
    #[error("GitHub auth HTTP error: {0}")]
    Http(String),
    /// GitHub API returned a non-2xx status when exchanging the App JWT.
    #[error("GitHub installation token exchange failed with HTTP {status}")]
    TokenExchangeFailed {
        /// HTTP status code returned by GitHub.
        status: u16,
    },
    /// GitHub API returned a malformed or empty installation token payload.
    #[error("invalid GitHub installation token response: {0}")]
    InvalidTokenResponse(String),
}

#[derive(Serialize)]
struct AppJwtClaims<'a> {
    iss: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct InstallationTokenResponse {
    token: String,
}

/// Cached GitHub authentication token provider.
///
/// For [`GitHubAuth::GitHubApp`], installation tokens are cached in an async [`moka::future::Cache`]
/// with single-flight coalescing (`try_get_with`) and a default 50-minute TTL (GitHub tokens expire
/// after 60 minutes).
#[derive(Clone)]
pub struct GitHubTokenProvider {
    auth: GitHubAuth,
    http: Client,
    cache: Cache<String, SecretString>,
}

impl std::fmt::Debug for GitHubTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubTokenProvider")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl GitHubTokenProvider {
    /// Create a new [`GitHubTokenProvider`] using pure-Rust `rustls` and the default 50-minute TTL.
    pub fn new(auth: GitHubAuth) -> Result<Self, GitHubAuthError> {
        Self::with_cache_ttl(auth, DEFAULT_TOKEN_CACHE_TTL)
    }

    /// Create a new [`GitHubTokenProvider`] with a custom installation-token cache TTL.
    pub fn with_cache_ttl(auth: GitHubAuth, ttl: Duration) -> Result<Self, GitHubAuthError> {
        ensure_rustls_ring_provider();
        let http = Client::builder()
            .use_rustls_tls()
            .user_agent(GITHUB_AUTH_USER_AGENT)
            .timeout(DEFAULT_AUTH_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| GitHubAuthError::Http(e.to_string()))?;

        let cache = Cache::builder().max_capacity(16).time_to_live(ttl).build();

        Ok(Self { auth, http, cache })
    }

    /// Return a reference to the configured [`GitHubAuth`] mode.
    #[must_use]
    pub fn auth(&self) -> &GitHubAuth {
        &self.auth
    }

    /// Return `true` if this provider is configured with credentials that can mint/supply a token.
    #[must_use]
    pub fn has_credentials(&self) -> bool {
        match &self.auth {
            GitHubAuth::Anonymous => false,
            GitHubAuth::StaticToken(token) => !token.is_empty(),
            GitHubAuth::GitHubApp {
                app_id,
                installation_id,
                private_key_pem,
                ..
            } => {
                !app_id.trim().is_empty()
                    && !installation_id.trim().is_empty()
                    && !private_key_pem.is_empty()
            }
        }
    }

    /// Evict all cached installation tokens (e.g. after a 401/rotation).
    pub async fn invalidate(&self) {
        self.cache.invalidate_all();
        self.cache.run_pending_tasks().await;
    }

    /// Mint an RS256 GitHub App JWT (`iss = app_id`, `iat = now - 60`, `exp = now + 540`).
    pub fn mint_app_jwt(
        app_id: &str,
        private_key_pem: &SecretString,
    ) -> Result<SecretString, GitHubAuthError> {
        let app_id = app_id.trim();
        if app_id.is_empty() {
            return Err(GitHubAuthError::InvalidConfiguration(
                "app_id must not be empty".to_string(),
            ));
        }
        if private_key_pem.is_empty() {
            return Err(GitHubAuthError::InvalidConfiguration(
                "private_key_pem must not be empty".to_string(),
            ));
        }

        let normalized = normalize_pem(private_key_pem.expose());
        let encoding_key = EncodingKey::from_rsa_pem(normalized.as_bytes())
            .map_err(|e| GitHubAuthError::InvalidPrivateKey(e.to_string()))?;

        let now = Utc::now().timestamp();
        let claims = AppJwtClaims {
            iss: app_id,
            iat: now - 60,
            exp: now + 540,
        };
        let header = Header::new(Algorithm::RS256);

        let jwt = encode(&header, &claims, &encoding_key)
            .map_err(|e| GitHubAuthError::JwtSign(e.to_string()))?;

        Ok(SecretString::new(jwt))
    }

    /// Resolve a GitHub Bearer token if authentication is configured.
    ///
    /// - [`GitHubAuth::Anonymous`] returns `Ok(None)`.
    /// - [`GitHubAuth::StaticToken`] returns `Ok(Some(token))` (or `Ok(None)` if empty).
    /// - [`GitHubAuth::GitHubApp`] returns a cached installation token, minting & exchanging a new
    ///   RS256 JWT on cache miss with single-flight coalescing.
    pub async fn get_token(&self) -> Result<Option<SecretString>, GitHubAuthError> {
        match &self.auth {
            GitHubAuth::Anonymous => Ok(None),
            GitHubAuth::StaticToken(token) => {
                if token.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(token.clone()))
                }
            }
            GitHubAuth::GitHubApp {
                app_id,
                installation_id,
                private_key_pem,
                api_base_url,
            } => {
                let app_id = app_id.trim();
                let installation_id = installation_id.trim();
                if app_id.is_empty() || installation_id.is_empty() || private_key_pem.is_empty() {
                    return Err(GitHubAuthError::InvalidConfiguration(
                        "app_id, installation_id, and private_key_pem must be non-empty"
                            .to_string(),
                    ));
                }

                let cache_key = format!("{app_id}:{installation_id}");
                let token = self
                    .cache
                    .try_get_with(cache_key, async {
                        self.exchange_installation_token(
                            app_id,
                            installation_id,
                            private_key_pem,
                            api_base_url,
                        )
                        .await
                    })
                    .await
                    .map_err(|arc_err: Arc<GitHubAuthError>| (*arc_err).clone())?;

                Ok(Some(token))
            }
        }
    }

    async fn exchange_installation_token(
        &self,
        app_id: &str,
        installation_id: &str,
        private_key_pem: &SecretString,
        api_base_url: &str,
    ) -> Result<SecretString, GitHubAuthError> {
        let jwt = Self::mint_app_jwt(app_id, private_key_pem)?;
        let base = if api_base_url.trim().is_empty() {
            DEFAULT_GITHUB_API_BASE_URL
        } else {
            api_base_url.trim().trim_end_matches('/')
        };
        let url = format!("{base}/app/installations/{installation_id}/access_tokens");

        debug!(
            app_id,
            installation_id,
            endpoint = %url,
            "exchanging GitHub App JWT for installation access token"
        );

        let response = self
            .http
            .post(&url)
            .header(ACCEPT, GITHUB_ACCEPT_HEADER)
            .header(USER_AGENT, GITHUB_AUTH_USER_AGENT)
            .header(GITHUB_API_VERSION_HEADER, GITHUB_API_VERSION_VALUE)
            .header(AUTHORIZATION, format!("Bearer {}", jwt.expose()))
            .send()
            .await
            .map_err(|e| GitHubAuthError::Http(e.to_string()))?;

        if !response.status().is_success() {
            return Err(GitHubAuthError::TokenExchangeFailed {
                status: response.status().as_u16(),
            });
        }

        let payload: InstallationTokenResponse = response
            .json()
            .await
            .map_err(|e| GitHubAuthError::InvalidTokenResponse(e.to_string()))?;

        if payload.token.is_empty() {
            return Err(GitHubAuthError::InvalidTokenResponse(
                "GitHub returned an empty installation token".to_string(),
            ));
        }

        Ok(SecretString::new(payload.token))
    }
}

/// Normalize single-line or `\n`-escaped PEM strings from BTP Credential Store / env vars.
fn normalize_pem(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('\n') {
        return trimmed.to_string();
    }
    if trimmed.contains("\\n") {
        return trimmed.replace("\\n", "\n");
    }

    // Re-wrap single-line space-separated PEM:
    // `-----BEGIN PRIVATE KEY----- MIIE... -----END PRIVATE KEY-----`
    let Some(rest) = trimmed.strip_prefix("-----BEGIN ") else {
        return trimmed.to_string();
    };
    let Some((label, after_begin)) = rest.split_once("-----") else {
        return trimmed.to_string();
    };
    let end_marker = format!("-----END {label}-----");
    let Some(body_raw) = after_begin.strip_suffix(&end_marker) else {
        return trimmed.to_string();
    };

    let compact: String = body_raw.chars().filter(|c| !c.is_whitespace()).collect();
    let wrapped = compact
        .as_bytes()
        .chunks(64)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join("\n");

    format!("-----BEGIN {label}-----\n{wrapped}\n{end_marker}")
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{DecodingKey, Validation, decode};
    use serde::Deserialize;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    /// Throwaway 2048-bit RSA keypair generated strictly for offline unit tests.
    fn test_rsa_private_pem() -> SecretString {
        let header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        let footer = ["-----END ", "PRIVATE KEY-----"].concat();
        let body = "\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCXlGtXnbyfsvqK\n\
AxqO4QaSSOk4/SOG3DkzDtnTk545IrGuco08WhadhiZ//Lf9UuE4cl+8lLJ2wq7f\n\
rk4TeJcVtspQ3Erz4JGAzBDc3UnhnHeA1efzg/jRtFKPxdLMnGa5/GgU8XyVbn5O\n\
pNWcXHOm31I5ytWB+rBEC+No2ZP2/MR56zfm7K0iIXkuTRllUCTwVPIXgU84u2ua\n\
tzG33bWZdRaub2LigaWNVMVlPql1PcJYSos1l8WP0AAGzsvHb/TBPJmGh8kfFmOT\n\
A4456yj5WBhss4yCuctLZLqdNWeeP+wXfCxWvWlNYu7aiL1VyxS5x46v8VpAzmek\n\
A7J/60aTAgMBAAECggEAFxhooJFql4ScMuIVLlbv+uL8EhBT1O0CFBr7qoaP8ZGt\n\
M/DFP0BUuMyjWhXl7MWvhju7BY88f+ba4T78K3BQyOCwg9CE5RK+6LpvCU/4PVVr\n\
SeiNrmdZxo3slHZmT4G3Dzh7nVFME7KhsRbhazEU+ASH0UFr9aF+MOgEzsl0B4ow\n\
tofJ05q+dZYVsQ0pEQNrM4jL1tS9OyA5zQXoI5jxnYes/2uo1G5Tkfg7M+XCZkE0\n\
pjUd5JFJJpUrvu0jHrV/BzBBhYNGd6oAuyJeStmgBH7GqIB81eYPBJ6ect9XPY6E\n\
Oh2OPQAglXBQ6dKg5sTBP2jqSD37wqcBuagZis/W7QKBgQDSdABq3UHUVWsHq6py\n\
BrbSPiKn1SABrYpyx4OIKTPqh2dqcXAPI545yG245VS4Y3V1AKhHOJW3nj2lyJ/O\n\
G3YFgb0+QskqqIpPTC5IB4U5fPBrlYG1WFrXGN3w8uyqmTQ+tS0xv2FhHp2Ez+xG\n\
t+63u51Idb3j/mUgoaQ9Kc8bDwKBgQC4YpUtKsamFLNirPqcphNjkQjqOBxCqgiv\n\
Xj1cogEe7i32TTV3Z5b71GR5angkul6qpqqbn8/0LoDFEg1ajyg6rkFv9bKLXWxr\n\
hDgBPXZ2SHtv/xhfxq74Owwf/Fqn5bXcxV0Bk3DB6NXj0IDig2l7j5nD9flD9/eD\n\
+6xaGWDsPQKBgQDLEuKAO+ZUxOPVcAG1q+Ln9sssFgyfcdzhqsGyNsgA7A2Pecy+\n\
3wjECzJNMwXQMzDY6Px4VRKrLwefnHsPwBHfeHSqynkhL6beo80Y9iDI+1VnCsox\n\
ugNWAYnQAij66YCvbdYhZeHKfGdVC+mbx8qTAnffvrWwdf8RQMihuGE/YwKBgBra\n\
AG97c0JscVNFbZmyddBiJrI1SahLqsgfKUB8Nz2R4g+kXszswQgbfiZQYv62RWME\n\
soPHWjltLEOGxXsSrgEdr1nmpgG1sTxXHPDRSpcfJxrAQ4RvIrvznWhrD6izwzBL\n\
baf1GM6kYcGzc5GJIatk1je7cnl7ewg1dnwIhhzhAoGBAJwaVEXnlHZ4Y42kA0Hd\n\
vdDh/B10Jh50DlktxRfUG6Y+nOXcjW0ri1Y7t+7IXc7tSayGrrXsGwh6Xyn+L/co\n\
RAST4whKdh0bULGOvkmadmZiX0y77O6SWbdqXWWHMvRBh2WgkppNaHKd4/OJjAGS\n\
NVaShSFt80GoAKVMAYkFHMQk";
        SecretString::new(format!("{header}\n{body}\n{footer}"))
    }

    fn test_rsa_public_pem() -> String {
        let header = ["-----BEGIN ", "PUBLIC KEY-----"].concat();
        let footer = ["-----END ", "PUBLIC KEY-----"].concat();
        let body = "\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAl5RrV528n7L6igMajuEG\n\
kkjpOP0jhtw5Mw7Z05OeOSKxrnKNPFoWnYYmf/y3/VLhOHJfvJSydsKu365OE3iX\n\
FbbKUNxK8+CRgMwQ3N1J4Zx3gNXn84P40bRSj8XSzJxmufxoFPF8lW5+TqTVnFxz\n\
pt9SOcrVgfqwRAvjaNmT9vzEees35uytIiF5Lk0ZZVAk8FTyF4FPOLtrmrcxt921\n\
mXUWrm9i4oGljVTFZT6pdT3CWEqLNZfFj9AABs7Lx2/0wTyZhofJHxZjkwOOOeso\n\
+VgYbLOMgrnLS2S6nTVnnj/sF3wsVr1pTWLu2oi9VcsUuceOr/FaQM5npAOyf+tG\n\
kwIDAQAB";
        format!("{header}\n{body}\n{footer}")
    }

    #[derive(Debug, Deserialize)]
    struct VerifiedClaims {
        iss: String,
        iat: i64,
        exp: i64,
    }

    #[test]
    fn debug_redacts_secrets() {
        let static_auth = GitHubAuth::StaticToken(SecretString::new("ghp_super_secret_value"));
        let dbg = format!("{static_auth:?}");
        assert!(!dbg.contains("ghp_super_secret_value"));
        assert!(dbg.contains("REDACTED"));

        let app_auth = GitHubAuth::GitHubApp {
            app_id: "12345".to_string(),
            installation_id: "67890".to_string(),
            private_key_pem: test_rsa_private_pem(),
            api_base_url: DEFAULT_GITHUB_API_BASE_URL.to_string(),
        };
        let app_dbg = format!("{app_auth:?}");
        assert!(!app_dbg.contains("MIIEvgIBADAN"));
        assert!(app_dbg.contains("REDACTED"));
    }

    #[test]
    fn mint_app_jwt_signs_valid_rs256_claims() {
        let jwt = GitHubTokenProvider::mint_app_jwt("987654", &test_rsa_private_pem())
            .expect("mint RS256 JWT");

        let pub_pem = test_rsa_public_pem();
        let decoding_key = DecodingKey::from_rsa_pem(pub_pem.as_bytes()).expect("public key");
        let validation = Validation::new(Algorithm::RS256);

        let data = decode::<VerifiedClaims>(jwt.expose(), &decoding_key, &validation)
            .expect("verify RS256 signature");

        assert_eq!(data.claims.iss, "987654");
        assert_eq!(data.claims.exp - data.claims.iat, 600);
        let now = Utc::now().timestamp();
        assert!((now - 65..=now - 55).contains(&data.claims.iat));
        assert!((now + 535..=now + 545).contains(&data.claims.exp));
    }

    #[test]
    fn mint_app_jwt_normalizes_single_line_pem() {
        let single_line = test_rsa_private_pem().expose().replace('\n', " ");
        let jwt = GitHubTokenProvider::mint_app_jwt("42", &SecretString::new(single_line))
            .expect("single-line PEM should normalize and sign");
        assert_eq!(jwt.expose().split('.').count(), 3);
    }

    #[tokio::test]
    async fn github_app_provider_exchanges_and_caches_token() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/app/installations/555111/access_tokens"))
            .and(header("Accept", "application/vnd.github+json"))
            .and(header("User-Agent", "tutorials-publisher-rs"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "token": "ghs_cached_installation_token_123",
                "expires_at": "2099-01-01T00:00:00Z"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = GitHubTokenProvider::new(GitHubAuth::GitHubApp {
            app_id: "123456".to_string(),
            installation_id: "555111".to_string(),
            private_key_pem: test_rsa_private_pem(),
            api_base_url: server.uri(),
        })
        .expect("build provider");

        let first = provider
            .get_token()
            .await
            .expect("first fetch")
            .expect("token present");
        let second = provider
            .get_token()
            .await
            .expect("cached fetch")
            .expect("token present");

        assert_eq!(first.expose(), "ghs_cached_installation_token_123");
        assert_eq!(second.expose(), "ghs_cached_installation_token_123");

        // Verify the received Authorization header carried a valid RS256 JWT.
        let received = server.received_requests().await.expect("received requests");
        assert_eq!(received.len(), 1);
        let auth_hdr = received[0]
            .headers
            .get("authorization")
            .expect("Authorization header")
            .to_str()
            .expect("utf-8 header");
        let bearer_jwt = auth_hdr
            .strip_prefix("Bearer ")
            .expect("Bearer prefix on App JWT");
        let pub_pem = test_rsa_public_pem();
        let decoding_key = DecodingKey::from_rsa_pem(pub_pem.as_bytes()).expect("public key");
        let verified = decode::<VerifiedClaims>(
            bearer_jwt,
            &decoding_key,
            &Validation::new(Algorithm::RS256),
        )
        .expect("valid RS256 JWT sent to GitHub API");
        assert_eq!(verified.claims.iss, "123456");
    }

    #[tokio::test]
    async fn anonymous_and_static_token_modes() {
        let anon = GitHubTokenProvider::new(GitHubAuth::Anonymous).expect("anon provider");
        assert!(!anon.has_credentials());
        assert!(anon.get_token().await.expect("anon ok").is_none());

        let static_prov = GitHubTokenProvider::new(GitHubAuth::StaticToken(SecretString::new(
            "ghp_static_token",
        )))
        .expect("static provider");
        assert!(static_prov.has_credentials());
        assert_eq!(
            static_prov
                .get_token()
                .await
                .expect("static ok")
                .expect("token")
                .expose(),
            "ghp_static_token"
        );
    }
}
