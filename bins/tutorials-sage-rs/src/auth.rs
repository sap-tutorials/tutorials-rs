//! Hybrid IAS + XSUAA JWT verification and SAP-default author policy enforcement for `tutorials-sage-rs`.

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sap_btp_xssec::{AuthenticatedPrincipal, JwtValidator, extract_bearer_token};
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tutorials_sage_db::{
    PrincipalKeyring, ResolvedAuthor, SageDbError, SageStore, check_sap_default_author,
};

/// Async JWT verification abstraction (production uses `XssecSageJwtBackend`; tests inject stubs).
pub trait SageJwtBackend: Send + Sync {
    fn verify_bearer<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPrincipal, String>> + Send + 'a>>;
}

/// Production JWT verifier backed by [`sap_btp_xssec::JwtValidator`] (IAS primary + XSUAA fallback).
pub struct XssecSageJwtBackend {
    validator: JwtValidator,
}

impl XssecSageJwtBackend {
    pub fn new(validator: JwtValidator) -> Self {
        Self { validator }
    }
}

impl SageJwtBackend for XssecSageJwtBackend {
    fn verify_bearer<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPrincipal, String>> + Send + 'a>> {
        Box::pin(async move {
            self.validator
                .validate(raw_token)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

/// Validate Bearer JWT, enforce SAP-default `Tutorial.Author` policy, compute principal
/// fingerprint (when keyring is configured), and resolve the DB author record.
pub async fn authenticate_author(
    headers: &HeaderMap,
    jwt_backend: Option<&Arc<dyn SageJwtBackend>>,
    keyring: Option<&Arc<PrincipalKeyring>>,
    store: &Arc<dyn SageStore>,
) -> Result<ResolvedAuthor, Response> {
    let Some(backend) = jwt_backend else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Authentication not configured" })),
        )
            .into_response());
    };
    let Some(auth_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(unauthorized_401("Bearer token required"));
    };
    let raw_token = match extract_bearer_token(auth_header) {
        Ok(t) if !t.is_empty() => t,
        _ => return Err(unauthorized_401("Malformed Bearer token")),
    };
    let principal = backend
        .verify_bearer(raw_token)
        .await
        .map_err(|_| unauthorized_401("Invalid Bearer token"))?;

    let sap_id = check_sap_default_author(&principal).map_err(|err| {
        tracing::warn!(
            reason = %err,
            origin = principal.origin.as_deref().unwrap_or(""),
            has_user_uuid = principal.user_uuid.is_some(),
            has_user_name = principal.user_name.is_some(),
            scope_count = principal.scopes.len(),
            "SAP-default author check rejected authenticated token"
        );
        sage_error_response(err)
    })?;

    let fingerprint = keyring.and_then(|kr| {
        kr.fingerprint(
            &principal.issuer,
            principal.zone_uuid.as_deref().unwrap_or(""),
            principal.origin.as_deref().unwrap_or(""),
            &sap_id,
        )
    });

    let resolved = store
        .resolve_author_user(
            &principal.issuer,
            &principal.subject,
            &sap_id,
            principal.email.as_deref(),
            fingerprint.as_deref(),
        )
        .await
        .map_err(sage_error_response)?;

    Ok(resolved.unwrap_or(ResolvedAuthor {
        db_user_id: String::new(),
        sap_id,
        email: principal.email,
        display_name: principal.user_name,
        principal_fingerprint: fingerprint,
    }))
}

pub fn sage_error_response(err: SageDbError) -> Response {
    let status =
        StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        Json(json!({
            "error": {
                "code": status.as_u16().to_string(),
                "message": err.to_string(),
            }
        })),
    )
        .into_response()
}

fn unauthorized_401(message: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized", "message": message })),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Bearer error="invalid_token""#),
    );
    resp
}
