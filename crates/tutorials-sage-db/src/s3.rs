//! Pure-Rust AWS S3 Object Store client (SigV4 GET) for BTP `objectstore` bindings.
//!
//! Reads `@cap-js/attachments` S3 objects stored under `TutorialAssets_content.URL`
//! when `TutorialAssets_content.CONTENT` is `NULL` in HANA (production configuration).

use crate::error::SageDbError;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sap_btp_env::{BtpEnvironment, SecretString, ServiceQuery};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Configuration for an S3-compatible BTP Object Store binding.
#[derive(Clone)]
pub struct S3ObjectStore {
    client: reqwest::Client,
    /// Base URL without trailing slash, e.g. `https://<bucket>.<host>` (or mock server URL).
    base_url: String,
    /// Host header value used in SigV4 canonical headers.
    host_header: String,
    region: String,
    access_key_id: String,
    secret_access_key: SecretString,
}

impl std::fmt::Debug for S3ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ObjectStore")
            .field("base_url", &self.base_url)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .finish()
    }
}

impl S3ObjectStore {
    /// Construct an S3 client targeting `https://{bucket}.{host}` in `region`.
    pub fn new(
        bucket: impl Into<String>,
        host: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: SecretString,
    ) -> Result<Self, SageDbError> {
        let bucket = bucket.into();
        let host = host.into();
        let host_header = format!("{}.{}", bucket.trim(), host.trim());
        let base_url = format!("https://{host_header}");
        Self::with_base_url(
            base_url,
            host_header,
            region,
            access_key_id,
            secret_access_key,
        )
    }

    /// Construct an S3 client with an explicit base URL (primarily for `wiremock` tests).
    pub fn with_base_url(
        base_url: impl Into<String>,
        host_header: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: SecretString,
    ) -> Result<Self, SageDbError> {
        sap_btp_env::ensure_rustls_ring_provider();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| SageDbError::Database(format!("S3 HTTP client init failed: {e}")))?;
        Ok(Self {
            client,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            host_header: host_header.into(),
            region: region.into(),
            access_key_id: access_key_id.into(),
            secret_access_key,
        })
    }

    /// Resolve `objectstore` credentials from `VCAP_SERVICES` via [`BtpEnvironment`].
    /// Returns `Ok(None)` if no `objectstore` service is bound.
    pub fn from_btp_env(env: &BtpEnvironment) -> Result<Option<Self>, SageDbError> {
        let Ok(svc) = env.find_service(&ServiceQuery::by_label("objectstore")) else {
            return Ok(None);
        };
        let creds = &svc.credentials;
        let bucket = creds
            .get("bucket")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SageDbError::Database("objectstore binding missing 'bucket' credential".into())
            })?;
        let host = creds
            .get("host")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SageDbError::Database("objectstore binding missing 'host' credential".into())
            })?;
        let region = creds
            .get("region")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SageDbError::Database("objectstore binding missing 'region' credential".into())
            })?;
        let access_key_id = creds
            .get("access_key_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SageDbError::Database(
                    "objectstore binding missing 'access_key_id' credential".into(),
                )
            })?;
        let secret_access_key = creds
            .get("secret_access_key")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(SecretString::new)
            .ok_or_else(|| {
                SageDbError::Database(
                    "objectstore binding missing 'secret_access_key' credential".into(),
                )
            })?;

        Ok(Some(Self::new(
            bucket,
            host,
            region,
            access_key_id,
            secret_access_key,
        )?))
    }

    /// Download an object by its S3 key using AWS SigV4 GET.
    pub async fn get_object(&self, key: &str) -> Result<Vec<u8>, SageDbError> {
        let canonical_uri = encode_s3_path(key);
        let url = format!("{}{}", self.base_url, canonical_uri);
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let auth_header = self.sign_get(&canonical_uri, now);

        let resp = self
            .client
            .get(&url)
            .header("host", &self.host_header)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", EMPTY_SHA256_HEX)
            .header("authorization", auth_header)
            .send()
            .await
            .map_err(|e| SageDbError::Database(format!("S3 GET failed: {e}")))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(SageDbError::NotFound(format!(
                "SAGE release binary not found in object store for key '{key}'"
            )));
        }
        if !status.is_success() {
            return Err(SageDbError::Database(format!(
                "S3 GET '{key}' returned HTTP {status}"
            )));
        }

        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| SageDbError::Database(format!("S3 body read failed: {e}")))
    }

    fn sign_get(&self, canonical_uri: &str, now: DateTime<Utc>) -> String {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            self.host_header, EMPTY_SHA256_HEX, amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "GET\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{EMPTY_SHA256_HEX}"
        );

        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_access_key.expose()).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        )
    }
}

fn encode_s3_path(key: &str) -> String {
    let trimmed = key.trim_start_matches('/');
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len() + 1);
    for segment in trimmed.split('/') {
        out.push('/');
        for byte in segment.as_bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(*byte as char);
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn encode_s3_path_preserves_slashes_and_encodes_specials() {
        assert_eq!(encode_s3_path("abc/def-1.0.vsix"), "/abc/def-1.0.vsix");
        assert_eq!(
            encode_s3_path("/dir/file name+1.vsix"),
            "/dir/file%20name%2B1.vsix"
        );
    }

    #[tokio::test]
    async fn s3_get_object_sends_sigv4_headers_and_returns_bytes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/test-key-123"))
            .and(header_exists("authorization"))
            .and(header_exists("x-amz-date"))
            .and(header_exists("x-amz-content-sha256"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"vsix-binary-payload"))
            .mount(&server)
            .await;

        let store = S3ObjectStore::with_base_url(
            server.uri(),
            "bucket.s3-eu-central-1.amazonaws.com",
            "eu-central-1",
            "AKIAIOSFODNN7EXAMPLE",
            SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        )
        .unwrap();

        let bytes = store.get_object("test-key-123").await.unwrap();
        assert_eq!(bytes, b"vsix-binary-payload");
    }

    #[tokio::test]
    async fn s3_get_object_maps_404_to_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/missing-key"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let store = S3ObjectStore::with_base_url(
            server.uri(),
            "bucket.s3-eu-central-1.amazonaws.com",
            "eu-central-1",
            "AKIAIOSFODNN7EXAMPLE",
            SecretString::new("secret"),
        )
        .unwrap();

        let err = store.get_object("missing-key").await.unwrap_err();
        assert!(matches!(err, SageDbError::NotFound(_)));
    }
}
