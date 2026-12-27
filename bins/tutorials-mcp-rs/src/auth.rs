//! Hybrid IAS + XSUAA JWT verification (`sap-btp-xssec`) and PAT (`Bearer pat_...`) authentication.

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sap_btp_xssec::{AuthProvider, AuthenticatedPrincipal, JwtValidator, extract_bearer_token};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tutorials_mcp_db::{JwtPrincipalClaims, JwtTokenKind, McpStore, ResolvedUser};

/// Async JWT verification abstraction (production uses [`XssecJwtBackend`]; tests inject stubs).
pub trait JwtAuthBackend: Send + Sync {
    fn verify_bearer<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPrincipal, String>> + Send + 'a>>;
}

/// Production JWT verifier backed by [`sap_btp_xssec::JwtValidator`] (hybrid IAS + XSUAA).
pub struct XssecJwtBackend {
    validator: JwtValidator,
}

impl XssecJwtBackend {
    pub fn new(validator: JwtValidator) -> Self {
        Self { validator }
    }
}

impl JwtAuthBackend for XssecJwtBackend {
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

/// Validate a `Bearer <jwt>` header via `JwtAuthBackend` and resolve the durable DB user.
pub async fn authenticate_jwt(
    headers: &HeaderMap,
    jwt_backend: Option<&Arc<dyn JwtAuthBackend>>,
    store: &Arc<dyn McpStore>,
) -> Result<ResolvedUser, Response> {
    let Some(backend) = jwt_backend else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "JWT authentication not configured" })),
        )
            .into_response());
    };
    let Some(auth_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(www_auth_401("invalid_token", "Bearer token required"));
    };
    let raw_token = match extract_bearer_token(auth_header) {
        Ok(t) if !t.is_empty() => t,
        _ => return Err(www_auth_401("invalid_token", "Malformed Bearer token")),
    };
    let principal = backend
        .verify_bearer(raw_token)
        .await
        .map_err(|_| www_auth_401("invalid_token", "JWT validation failed"))?;

    let (kind, origin) = match principal.provider {
        AuthProvider::Xsuaa => (JwtTokenKind::Xsuaa, principal.origin),
        // An IAS claim named `origin` can never establish `sap.default` provenance
        // (`packages/core/provider-principal.js#verifiedPrincipalFromUser`).
        AuthProvider::Ias => (JwtTokenKind::Ias, Some("ias".to_owned())),
    };
    let claims = JwtPrincipalClaims {
        kind,
        issuer: principal.issuer,
        subject: principal.subject,
        origin,
        user_uuid: principal.user_uuid,
        user_name: principal.user_name,
        email: principal.email,
        scopes: principal.scopes,
        xsappname: principal.xsappname,
        raw_token: Some(raw_token.to_owned()),
    };

    store
        .resolve_jwt_user(&claims)
        .await
        .map_err(|_| www_auth_401("invalid_token", "Unable to resolve developer user"))
}

/// Validate a `Bearer pat_...` token on `/mcp-pat/*` against fresh HANA state.
///
/// Exact parity with `srv/lib/mcp-pat-middleware.js`:
/// - Missing or non-`pat_` Bearer prefix → HTTP 401 JSON-RPC `-32001`.
/// - Revoked / expired / unknown / anonymized PAT → HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token"` and `{ "error": "invalid_token" }`.
pub async fn authenticate_pat(
    headers: &HeaderMap,
    request_id: Value,
    store: &Arc<dyn McpStore>,
) -> Result<ResolvedUser, Response> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let Some(raw_pat) = auth_header.strip_prefix("Bearer ") else {
        return Err(pat_required_jsonrpc_401(request_id));
    };
    let raw_pat = raw_pat.trim();
    if !raw_pat.starts_with("pat_") {
        return Err(pat_required_jsonrpc_401(request_id));
    }

    match store.validate_pat(raw_pat).await {
        Ok(res) => Ok(res.user),
        Err(_) => Err(invalid_pat_401()),
    }
}

fn pat_required_jsonrpc_401(id: Value) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "jsonrpc": "2.0",
            "error": {
                "code": -32001,
                "message": "Authorization error (401): PAT required on /mcp-pat/*."
            },
            "id": id
        })),
    )
        .into_response()
}

fn invalid_pat_401() -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "invalid_token" })),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Bearer error="invalid_token""#),
    );
    resp
}

fn www_auth_401(code: &str, message: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": code, "message": message })),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Bearer error="invalid_token""#),
    );
    resp
}
