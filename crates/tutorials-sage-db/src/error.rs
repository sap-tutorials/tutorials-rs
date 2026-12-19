//! Unified error types for `tutorials-sage-db`.

use sap_hdbhelper_pool::HanaPoolError;
use sap_hdbhelper_pool::hdbconnect_async::HdbError;
use thiserror::Error;
use tutorials_rules_vr::RulesVrError;

/// Unified error type returned by [`crate::SageStore`] and [`crate::policy`] helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SageDbError {
    /// Caller authentication failed (401).
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Caller is authenticated but lacks permission or failed SAP-default author policy (403).
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Requested resource (tutorial, TutorialMeta, publish run, SAGE release/asset) was not found (404).
    #[error("not found: {0}")]
    NotFound(String),

    /// Invalid input parameter supplied by the caller (400).
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Conflicting state such as `rules.vr` SHA-256 fingerprint mismatch or unresolved sentinel (409).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Underlying SAP HANA or persistence failure (500).
    #[error("database error: {0}")]
    Database(String),
}

impl SageDbError {
    /// Corresponding HTTP status code for this error (`400`, `401`, `403`, `404`, `409`, or `500`).
    #[must_use]
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::BadRequest(_) => 400,
            Self::Conflict(_) => 409,
            Self::Database(_) => 500,
        }
    }
}

impl From<HanaPoolError> for SageDbError {
    fn from(err: HanaPoolError) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<HdbError> for SageDbError {
    fn from(err: HdbError) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<RulesVrError> for SageDbError {
    fn from(err: RulesVrError) -> Self {
        match err {
            RulesVrError::InvalidInput(msg) => Self::BadRequest(msg),
            RulesVrError::FingerprintMismatch(msg) | RulesVrError::UnresolvedSentinel(msg) => {
                Self::Conflict(msg)
            }
        }
    }
}
