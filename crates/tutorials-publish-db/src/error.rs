//! Error types for [`crate::PublishStore`] persistence operations.

use thiserror::Error;

/// Errors returned by [`crate::PublishStore`] implementations.
#[derive(Debug, Error)]
pub enum PublishDbError {
    /// Another publish session currently holds the `content-publish` advisory lock (HTTP 409).
    #[error("publish lock conflict: {0}")]
    LockConflict(String),

    /// No publish session exists for the supplied `session_id` (HTTP 404).
    #[error("publish session not found: {0}")]
    SessionNotFound(String),

    /// Session exists but is not in a valid state for the requested transition (HTTP 409).
    #[error("invalid publish session state: {0}")]
    InvalidSessionState(String),

    /// Caller supplied malformed input, e.g. invalid gzip bytes or empty slug (HTTP 400).
    #[error("invalid publish input: {0}")]
    BadInput(String),

    /// Published `__shell__` HTML is missing or failed marker parsing (HTTP 500).
    #[error("chrome shell unavailable: {0}")]
    ShellUnavailable(String),

    /// Underlying database pool, SQL execution, or row decoding error (HTTP 500).
    #[error("database error: {0}")]
    Database(String),
}

impl PublishDbError {
    /// Map this error to its canonical HTTP status code.
    #[must_use]
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::LockConflict(_) | Self::InvalidSessionState(_) => 409,
            Self::SessionNotFound(_) => 404,
            Self::BadInput(_) => 400,
            Self::ShellUnavailable(_) | Self::Database(_) => 500,
        }
    }
}

impl From<sap_hdbhelper_pool::HanaPoolError> for PublishDbError {
    fn from(err: sap_hdbhelper_pool::HanaPoolError) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<sap_hdbhelper_pool::hdbconnect_async::HdbError> for PublishDbError {
    fn from(err: sap_hdbhelper_pool::hdbconnect_async::HdbError) -> Self {
        if let Some(se) = err.server_error() {
            Self::Database(format!("HANA SQL error {}: {}", se.code(), se.text()))
        } else {
            Self::Database(err.to_string())
        }
    }
}

/// Convenience result alias for [`PublishDbError`].
pub type Result<T> = std::result::Result<T, PublishDbError>;
