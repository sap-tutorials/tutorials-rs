//! SAP-default author authorization policy and CredStore HMAC-SHA-256 principal keyring.
//!
//! Pure-Rust port of `srv-sage/author-policy.js`, `packages/core/provider-principal.js`,
//! and `packages/core/principal-fingerprint.js`.

use crate::error::SageDbError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use regex::Regex;
use sap_btp_xssec::AuthenticatedPrincipal;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

type HmacSha256 = Hmac<Sha256>;

/// Required local/full scope for SAGE author operations.
pub const TUTORIAL_AUTHOR_SCOPE: &str = "Tutorial.Author";

/// Required XSUAA/IAS identity origin for SAP-default authors.
pub const SAP_DEFAULT_ORIGIN: &str = "sap.default";

/// Domain-separation prefix for `PRINCIPAL_FINGERPRINT_KEYRING` HMAC-SHA-256 digests.
pub const PRINCIPAL_FINGERPRINT_DOMAIN: &[u8] = b"granite-principal-v1\0";

/// Maximum number of retained rotation keys in [`PrincipalKeyring`].
pub const MAX_KEYRING_KEYS: usize = 16;

/// Minimum raw key byte length (256 bits) for every key in [`PrincipalKeyring`].
pub const MIN_KEYRING_KEY_BYTES: usize = 32;

static RE_SAP_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[CIDPS][0-9]{5,12}$").expect("valid SAP ID regex"));

static RE_KEY_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,32}$").expect("valid keyring keyId regex"));

/// Resolved database author identity returned by [`crate::SageStore::resolve_author_user`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedAuthor {
    pub db_user_id: String,
    pub sap_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub principal_fingerprint: Option<String>,
}

/// Returns `true` iff `s` is a canonical SAP user ID matching `^[CIDPS][0-9]{5,12}$`.
#[must_use]
pub fn is_valid_sap_id(s: &str) -> bool {
    RE_SAP_ID.is_match(s)
}

/// Enforce the SAP-default author gate on an authenticated JWT principal.
///
/// Requires:
/// 1. `Tutorial.Author` role (`has_local_scope("Tutorial.Author") || has_scope("Tutorial.Author")`).
/// 2. Exact `origin == Some("sap.default")`.
/// 3. A valid SAP ID (`^[CIDPS][0-9]{5,12}$`) in `principal.user_uuid` (canonical XSUAA
///    `sap.default` claim per `provider-principal.js`), `principal.user_name`, or `principal.subject`.
///
/// Returns the verified SAP ID on success, or [`SageDbError::Forbidden`] (HTTP 403).
pub fn check_sap_default_author(principal: &AuthenticatedPrincipal) -> Result<String, SageDbError> {
    let has_author_role = principal.has_local_scope(TUTORIAL_AUTHOR_SCOPE)
        || principal.has_scope(TUTORIAL_AUTHOR_SCOPE);
    if !has_author_role {
        return Err(SageDbError::Forbidden(
            "SAP-default author access required: missing Tutorial.Author scope".into(),
        ));
    }

    if principal.origin.as_deref() != Some(SAP_DEFAULT_ORIGIN) {
        return Err(SageDbError::Forbidden(
            "SAP-default author access required: origin must be sap.default".into(),
        ));
    }

    let sap_id = principal
        .user_uuid
        .as_deref()
        .filter(|candidate| is_valid_sap_id(candidate))
        .or_else(|| {
            principal
                .user_name
                .as_deref()
                .filter(|candidate| is_valid_sap_id(candidate))
        })
        .or_else(|| is_valid_sap_id(&principal.subject).then_some(principal.subject.as_str()))
        .ok_or_else(|| {
            SageDbError::Forbidden(
                "SAP-default author access required: valid SAP ID missing from token".into(),
            )
        })?;

    Ok(sap_id.to_owned())
}

#[derive(Deserialize)]
struct RawKeyringJson {
    active: Option<String>,
    keys: Option<BTreeMap<String, String>>,
}

/// CredStore HMAC-SHA-256 keyring (`PRINCIPAL_FINGERPRINT_KEYRING`) supporting key rotation.
///
/// Mirrors `packages/core/principal-fingerprint.js`:
/// - JSON schema: `{ "active": "<kid>", "keys": { "<kid>": "<canonical-base64 >=32 bytes>" } }`
/// - Up to 16 keys, key IDs matching `^[a-zA-Z0-9_-]{1,32}$`
/// - Every key must decode via canonical standard Base64 to at least 32 raw bytes
/// - Digest: `HMAC-SHA-256(key, b"granite-principal-v1\0" || JSON.stringify([issuer, zone_id, origin, principal_id]))`
#[derive(Clone)]
pub struct PrincipalKeyring {
    active: String,
    keys: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for PrincipalKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        f.debug_struct("PrincipalKeyring")
            .field("active", &self.active)
            .field("key_ids", &kids)
            .finish()
    }
}

impl PrincipalKeyring {
    /// Parse and strictly validate a `PRINCIPAL_FINGERPRINT_KEYRING` JSON secret.
    pub fn from_json(raw: &str) -> Result<Self, SageDbError> {
        let parsed: RawKeyringJson = serde_json::from_str(raw).map_err(|err| {
            SageDbError::BadRequest(format!("invalid principal keyring JSON: {err}"))
        })?;

        let active = parsed.active.unwrap_or_default();
        if !RE_KEY_ID.is_match(&active) {
            return Err(SageDbError::BadRequest(
                "principal keyring 'active' key ID is missing or invalid".into(),
            ));
        }

        let raw_keys = parsed.keys.ok_or_else(|| {
            SageDbError::BadRequest("principal keyring 'keys' map is missing".into())
        })?;

        if raw_keys.is_empty() || raw_keys.len() > MAX_KEYRING_KEYS {
            return Err(SageDbError::BadRequest(format!(
                "principal keyring must contain between 1 and {MAX_KEYRING_KEYS} keys"
            )));
        }

        if !raw_keys.contains_key(&active) {
            return Err(SageDbError::BadRequest(format!(
                "principal keyring active key '{active}' is not present in 'keys'"
            )));
        }

        let mut decoded_keys = BTreeMap::new();
        for (kid, encoded) in raw_keys {
            if !RE_KEY_ID.is_match(&kid) {
                return Err(SageDbError::BadRequest(format!(
                    "principal keyring key ID '{kid}' is invalid"
                )));
            }
            let bytes = BASE64_STANDARD.decode(&encoded).map_err(|_| {
                SageDbError::BadRequest(format!(
                    "principal keyring key '{kid}' is not valid base64"
                ))
            })?;
            if bytes.len() < MIN_KEYRING_KEY_BYTES {
                return Err(SageDbError::BadRequest(format!(
                    "principal keyring key '{kid}' must decode to at least {MIN_KEYRING_KEY_BYTES} bytes"
                )));
            }
            if BASE64_STANDARD.encode(&bytes) != encoded {
                return Err(SageDbError::BadRequest(format!(
                    "principal keyring key '{kid}' must be canonical base64"
                )));
            }
            decoded_keys.insert(kid, bytes);
        }

        Ok(Self {
            active,
            keys: decoded_keys,
        })
    }

    /// Return the active key identifier.
    #[must_use]
    pub fn active_key_id(&self) -> &str {
        &self.active
    }

    /// Return the number of keys retained in the keyring.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when the keyring contains no keys (always `false` for validated keyrings).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Compute the active-key HMAC-SHA-256 fingerprint as 64-character lowercase hex.
    ///
    /// Computes `HMAC-SHA-256(active_key, b"granite-principal-v1\0" || compact_json([issuer, zone_id, origin, principal_id]))`.
    #[must_use]
    pub fn fingerprint(
        &self,
        issuer: &str,
        zone_id: &str,
        origin: &str,
        principal_id: &str,
    ) -> Option<String> {
        let key = self.keys.get(&self.active)?;
        let payload = canonical_principal_key(issuer, zone_id, origin, principal_id)?;
        compute_hmac_hex(key, &payload)
    }

    /// Compute HMAC-SHA-256 fingerprints across ALL retained rotation keys (active key first,
    /// then remaining keys in sorted key-ID order) so lookups survive key rotation.
    #[must_use]
    pub fn all_fingerprints(
        &self,
        issuer: &str,
        zone_id: &str,
        origin: &str,
        principal_id: &str,
    ) -> Vec<String> {
        self.keyed_fingerprints(issuer, zone_id, origin, principal_id)
            .into_iter()
            .map(|(_, fp)| fp)
            .collect()
    }

    /// Compute `(key_id, fingerprint)` pairs across all retained keys (active key first).
    #[must_use]
    pub fn keyed_fingerprints(
        &self,
        issuer: &str,
        zone_id: &str,
        origin: &str,
        principal_id: &str,
    ) -> Vec<(String, String)> {
        let Some(payload) = canonical_principal_key(issuer, zone_id, origin, principal_id) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(self.keys.len());
        if let Some(active_key) = self.keys.get(&self.active)
            && let Some(fp) = compute_hmac_hex(active_key, &payload)
        {
            out.push((self.active.clone(), fp));
        }
        for (kid, key) in &self.keys {
            if kid == &self.active {
                continue;
            }
            if let Some(fp) = compute_hmac_hex(key, &payload) {
                out.push((kid.clone(), fp));
            }
        }
        out
    }
}

fn canonical_principal_key(
    issuer: &str,
    zone_id: &str,
    origin: &str,
    principal_id: &str,
) -> Option<String> {
    if issuer.is_empty() || zone_id.is_empty() || origin.is_empty() || principal_id.is_empty() {
        return None;
    }
    serde_json::to_string(&[issuer, zone_id, origin, principal_id]).ok()
}

fn compute_hmac_hex(key: &[u8], principal_key_json: &str) -> Option<String> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(PRINCIPAL_FINGERPRINT_DOMAIN);
    mac.update(principal_key_json.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}
