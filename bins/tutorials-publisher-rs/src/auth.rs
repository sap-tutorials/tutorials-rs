//! Bearer API key resolution (BTP Credential Store with env fallback) and constant-time check.

use sap_btp_credstore::CredStoreClient;
use sap_btp_env::SecretString;
use std::sync::Arc;
use tracing::{info, warn};
use tutorials_shell::sha256_hex;

/// Resolves `CONTENT_API_KEY` from BTP Credential Store (cached 5m inside `CredStoreClient`)
/// or falls back to a static configured key (env / tests).
#[derive(Clone)]
pub struct ApiKeyVerifier {
    credstore: Option<Arc<CredStoreClient>>,
    secret_name: String,
    fallback_key: Option<SecretString>,
}

impl ApiKeyVerifier {
    /// Static verifier (for tests or env-only local runs).
    pub fn from_static(key: Option<SecretString>) -> Self {
        Self {
            credstore: None,
            secret_name: "CONTENT_API_KEY".into(),
            fallback_key: key,
        }
    }

    /// Credential-Store-backed verifier with optional env fallback.
    pub fn with_credstore(
        credstore: Arc<CredStoreClient>,
        secret_name: impl Into<String>,
        fallback_key: Option<SecretString>,
    ) -> Self {
        Self {
            credstore: Some(credstore),
            secret_name: secret_name.into(),
            fallback_key,
        }
    }

    /// Resolve the active `CONTENT_API_KEY`. Returns `None` if unconfigured (→ HTTP 503).
    pub async fn resolve_key(&self) -> Option<SecretString> {
        if let Some(ref cs) = self.credstore {
            match cs.read_password_value(&self.secret_name).await {
                Ok(Some(secret)) if !secret.expose().is_empty() => return Some(secret),
                Ok(_) => warn!(secret = %self.secret_name, "credstore returned empty/missing key"),
                Err(err) => {
                    warn!(secret = %self.secret_name, error = %err, "credstore read failed; checking fallback")
                }
            }
        }
        if let Some(ref fb) = self.fallback_key
            && !fb.expose().is_empty()
        {
            return Some(fb.clone());
        }
        None
    }

    /// Verify a `Bearer <token>` header in constant time (via SHA-256 digest comparison).
    pub async fn verify_bearer(&self, auth_header: Option<&str>) -> AuthCheck {
        let Some(expected) = self.resolve_key().await else {
            return AuthCheck::NotConfigured;
        };
        let Some(raw) = auth_header else {
            return AuthCheck::Unauthorized;
        };
        let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
            return AuthCheck::Unauthorized;
        };
        if constant_time_str_eq(token, expected.expose()) {
            AuthCheck::Authorized
        } else {
            info!("rejected invalid CONTENT_API_KEY bearer token");
            AuthCheck::Unauthorized
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCheck {
    Authorized,
    Unauthorized,
    NotConfigured,
}

/// Compare two strings in constant time by hashing both with SHA-256 and XOR-accumulating.
fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = sha256_hex(a.as_bytes());
    let db = sha256_hex(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in da.as_bytes().iter().zip(db.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}
