//! Error types for `tutorials-mcp-db`.

use sap_btp_destination::DestinationError;
use sap_hdbhelper_pool::HanaPoolError;
use sap_hdbhelper_pool::hdbconnect_async::HdbError;
use thiserror::Error;

/// Unified error type returned by [`crate::McpStore`] and [`crate::WriteForwarder`].
#[derive(Debug, Error)]
pub enum McpDbError {
    /// Caller authentication failed (invalid/revoked/expired PAT, anonymized user, or unresolvable JWT identity).
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Caller is authenticated but lacks permission (e.g. non-owner reading tutorial feedback or read-only PAT).
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Requested entity (tutorial, step, etc.) was not found or is hidden by visibility gating.
    #[error("not found: {0}")]
    NotFound(String),

    /// Invalid input parameter supplied by the caller.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Application-level OData client error (`400` or `404` JSON error envelope) returned by the main CAP service.
    #[error("upstream OData error ({status}): {body}")]
    UpstreamError {
        /// HTTP status code (`400` or `404`).
        status: u16,
        /// Raw JSON body or error message returned by upstream.
        body: String,
    },

    /// Transport, timeout, destination-resolution, or non-application HTTP failure when forwarding writes.
    #[error("upstream unavailable: {0}")]
    UpstreamUnavailable(String),

    /// Underlying SAP HANA or store failure.
    #[error("database error: {0}")]
    Database(String),
}

impl From<HanaPoolError> for McpDbError {
    fn from(err: HanaPoolError) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<HdbError> for McpDbError {
    fn from(err: HdbError) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<DestinationError> for McpDbError {
    fn from(err: DestinationError) -> Self {
        Self::UpstreamUnavailable(err.to_string())
    }
}

impl From<reqwest::Error> for McpDbError {
    fn from(err: reqwest::Error) -> Self {
        Self::UpstreamUnavailable(err.to_string())
    }
}
