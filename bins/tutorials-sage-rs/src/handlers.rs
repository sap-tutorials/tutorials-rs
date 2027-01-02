//! HTTP & OData route handlers for `tutorials-sage-rs`.

use crate::auth::{SageJwtBackend, authenticate_author, sage_error_response};
use crate::odata_params::parse_odata_segment;
use crate::preview::{PreviewGate, PreviewRenderInput, PreviewRenderer, render_error_html};
use crate::semver_gate::{is_version_blocked, is_version_gate_exempt};
use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tutorials_naming::{
    NamingAuditor, NamingEntry, NamingRule, build_naming_bundle_from_entries, lookup_naming_terms,
};
use tutorials_sage_db::{PrincipalKeyring, PublishMonitorQuery, SageDbError, SageStore};

const VERSION_CACHE_TTL: Duration = Duration::from_secs(30);
const NAMING_CACHE_TTL: Duration = Duration::from_secs(60);
const PREVIEW_SHELL_CACHE_TTL: Duration = Duration::from_secs(300);

type MinVersionCache = Arc<RwLock<Option<(Instant, Option<String>)>>>;

struct CachedNamingCorpus {
    loaded_at: Instant,
    rules: Vec<NamingRule>,
    entries: Vec<NamingEntry>,
    auditor: Arc<NamingAuditor>,
}

struct CachedPreviewShell {
    loaded_at: Instant,
    etag: String,
    shell_html: Option<String>,
}

/// Shared application state for `tutorials-sage-rs`.
#[derive(Clone)]
pub struct SageAppState {
    pub store: Arc<dyn SageStore>,
    pub jwt_backend: Option<Arc<dyn SageJwtBackend>>,
    pub keyring: Option<Arc<PrincipalKeyring>>,
    pub preview_gate: PreviewGate,
    pub preview_renderer: Arc<dyn PreviewRenderer>,
    pub namespace: String,
    min_version_cache: MinVersionCache,
    naming_cache: Arc<RwLock<Option<CachedNamingCorpus>>>,
    preview_shell_cache: Arc<RwLock<Option<CachedPreviewShell>>>,
}

impl SageAppState {
    pub fn new(
        store: Arc<dyn SageStore>,
        jwt_backend: Option<Arc<dyn SageJwtBackend>>,
        keyring: Option<Arc<PrincipalKeyring>>,
        preview_gate: PreviewGate,
        preview_renderer: Arc<dyn PreviewRenderer>,
        namespace: impl Into<String>,
    ) -> Self {
        Self {
            store,
            jwt_backend,
            keyring,
            preview_gate,
            preview_renderer,
            namespace: namespace.into(),
            min_version_cache: Arc::new(RwLock::new(None)),
            naming_cache: Arc::new(RwLock::new(None)),
            preview_shell_cache: Arc::new(RwLock::new(None)),
        }
    }

    async fn cached_min_required_version(&self) -> Option<String> {
        {
            let guard = self.min_version_cache.read().await;
            if let Some((at, ref ver)) = *guard
                && at.elapsed() < VERSION_CACHE_TTL
            {
                return ver.clone();
            }
        }
        // Fail-open on DB error matching srv-sage/server.js.
        let fetched = self
            .store
            .get_min_required_sage_version()
            .await
            .ok()
            .flatten();
        let mut guard = self.min_version_cache.write().await;
        *guard = Some((Instant::now(), fetched.clone()));
        fetched
    }

    async fn cached_naming_corpus(
        &self,
    ) -> Result<(Vec<NamingRule>, Vec<NamingEntry>, Arc<NamingAuditor>), SageDbError> {
        {
            let guard = self.naming_cache.read().await;
            if let Some(ref c) = *guard
                && c.loaded_at.elapsed() < NAMING_CACHE_TTL
            {
                return Ok((c.rules.clone(), c.entries.clone(), c.auditor.clone()));
            }
        }
        let (rules, entries) = self.store.load_naming_corpus().await?;
        let auditor = Arc::new(NamingAuditor::compile(rules.clone()));
        let mut guard = self.naming_cache.write().await;
        *guard = Some(CachedNamingCorpus {
            loaded_at: Instant::now(),
            rules: rules.clone(),
            entries: entries.clone(),
            auditor: auditor.clone(),
        });
        Ok((rules, entries, auditor))
    }

    async fn cached_preview_shell(&self) -> Result<(String, Option<String>), SageDbError> {
        {
            let guard = self.preview_shell_cache.read().await;
            if let Some(ref c) = *guard
                && c.loaded_at.elapsed() < PREVIEW_SHELL_CACHE_TTL
            {
                return Ok((c.etag.clone(), c.shell_html.clone()));
            }
        }
        let shell_html = self.store.load_active_shell_html().await?;
        let etag = match shell_html.as_deref() {
            Some(html) if !html.is_empty() => {
                let digest = tutorials_shell::sha256_hex(html.as_bytes());
                format!(r#"W/"{}""#, &digest[..16.min(digest.len())])
            }
            _ => String::new(),
        };
        let mut guard = self.preview_shell_cache.write().await;
        *guard = Some(CachedPreviewShell {
            loaded_at: Instant::now(),
            etag: etag.clone(),
            shell_html: shell_html.clone(),
        });
        Ok((etag, shell_html))
    }
}

/// Version-gate middleware enforcing `X-Sage-Version >= minRequiredVersion` (HTTP 426).
pub async fn version_gate_middleware(
    State(state): State<SageAppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if !is_version_gate_exempt(path) {
        let client_ver = req
            .headers()
            .get("x-sage-version")
            .and_then(|v| v.to_str().ok());
        if client_ver.is_some() {
            let min_ver = state.cached_min_required_version().await;
            if is_version_blocked(client_ver, min_ver.as_deref()) {
                return (
                    StatusCode::UPGRADE_REQUIRED,
                    Json(json!({
                        "error": "UPGRADE_REQUIRED",
                        "message": "SAGE extension version is below the minimum required version",
                        "minRequiredVersion": min_ver,
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// `GET /healthz` — anonymous SAGE health route (`{"status":"ok","channel":"sage"}`).
pub async fn healthz() -> Response {
    (
        StatusCode::OK,
        Json(json!({ "status": "ok", "channel": "sage" })),
    )
        .into_response()
}

/// `GET /health/ready` — DB readiness probe.
pub async fn health_ready(State(state): State<SageAppState>) -> Response {
    match state.store.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "service": "tutorials-sage-rs",
                "channel": "sage",
                "namespace": state.namespace,
                "version": env!("CARGO_PKG_VERSION"),
                "releaseTag": env!("TUTORIALS_RS_RELEASE_TAG"),
                "buildSha": env!("TUTORIALS_RS_BUILD_SHA"),
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("readiness check failed: {err}") })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct VersionQuery {
    #[serde(default)]
    pub current: Option<String>,
}

/// `GET /api/sage/version?current=<semver>` — anonymous version policy check.
pub async fn sage_version_handler(
    State(state): State<SageAppState>,
    Query(query): Query<VersionQuery>,
) -> Response {
    match state
        .store
        .get_sage_version_info(query.current.as_deref())
        .await
    {
        Ok(info) => {
            let mut resp = (StatusCode::OK, Json(info)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "INTERNAL_ERROR", "message": err.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /api/sage/releases/{version}/download` — SAP-default author `.vsix` download.
pub async fn sage_release_download_handler(
    State(state): State<SageAppState>,
    Path(version): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authenticate_author(
        &headers,
        state.jwt_backend.as_ref(),
        state.keyring.as_ref(),
        &state.store,
    )
    .await
    {
        return resp;
    }

    match state.store.load_sage_release_asset(&version).await {
        Ok(asset) => {
            let mut resp = (StatusCode::OK, asset.bytes).into_response();
            let h = resp.headers_mut();
            if let Ok(ct) = HeaderValue::from_str(&asset.content_type) {
                h.insert(header::CONTENT_TYPE, ct);
            }
            let safe_filename = asset.filename.replace(['"', '\r', '\n', '\\'], "_");
            if let Ok(cd) =
                HeaderValue::from_str(&format!(r#"attachment; filename="{safe_filename}""#))
            {
                h.insert(header::CONTENT_DISPOSITION, cd);
            }
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            if let Some(hash) = asset.content_hash
                && let Ok(hv) = HeaderValue::from_str(&hash)
            {
                h.insert("x-sage-content-hash", hv);
            }
            resp
        }
        Err(SageDbError::NotFound(msg)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "NOT_FOUND", "message": msg })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "INTERNAL_ERROR", "message": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /preview/render` — backpressure-safe preview rendering.
///
/// Order of operations (fixes the Node `srv-sage` pre-semaphore 50 MB memory bug):
/// 1. Authenticate SAP-default author.
/// 2. Acquire [`PreviewGate`] semaphore permit BEFORE reading the body stream (503 `{"error":"busy"}` on timeout).
/// 3. Read request body up to `max_body_bytes` (50 MiB, HTTP 413 if exceeded).
/// 4. Parse JSON `{ markdown, rulesVr? }` (400 if invalid).
/// 5. Render HTML (`text/html; charset=utf-8`, HTTP 200; render failures return escaped HTML error page with 200).
pub async fn preview_render_handler(
    State(state): State<SageAppState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Err(resp) = authenticate_author(
        &headers,
        state.jwt_backend.as_ref(),
        state.keyring.as_ref(),
        &state.store,
    )
    .await
    {
        return resp;
    }

    let Some(_permit) = state.preview_gate.acquire_before_body().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "busy" })),
        )
            .into_response();
    };

    let bytes = match axum::body::to_bytes(body, state.preview_gate.max_body_bytes()).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Preview payload exceeds maximum size" })),
            )
                .into_response();
        }
    };

    let input: PreviewRenderInput = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid preview request JSON: {err}") })),
            )
                .into_response();
        }
    };

    let html = match state.preview_renderer.render(&input).await {
        Ok(rendered) => rendered,
        Err(err) => render_error_html(&err),
    };

    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

/// `GET /author/{segment}` — OData V4 entity sets and functions (`MyOwnedTutorials`,
/// `Tags`, `getNamingBundle(...)`, `getPublishMonitorRuns(...)`, `getPublishMonitorRunDetail(...)`).
pub async fn author_get_handler(
    State(state): State<SageAppState>,
    Path(segment): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let author = match authenticate_author(
        &headers,
        state.jwt_backend.as_ref(),
        state.keyring.as_ref(),
        &state.store,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let parsed = parse_odata_segment(&segment);
    match parsed.name.as_str() {
        "MyOwnedTutorials" => {
            if author.db_user_id.is_empty() {
                return (StatusCode::OK, Json(json!({ "value": [] }))).into_response();
            }
            match state.store.get_my_owned_tutorials(&author.db_user_id).await {
                Ok(rows) => (StatusCode::OK, Json(json!({ "value": rows }))).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        "Tags" => {
            let top = query.get("$top").and_then(|s| s.parse::<usize>().ok());
            let skip = query.get("$skip").and_then(|s| s.parse::<usize>().ok());
            match state.store.list_tags(top, skip).await {
                Ok(rows) => (StatusCode::OK, Json(json!({ "value": rows }))).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        "getNamingBundle" => {
            let client_etag = parsed
                .params
                .get("etag")
                .filter(|s| !s.is_empty())
                .map(String::as_str)
                .or_else(|| {
                    query
                        .get("etag")
                        .filter(|s| !s.is_empty())
                        .map(String::as_str)
                })
                .or_else(|| {
                    headers
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .filter(|s| !s.is_empty())
                });

            match state.cached_naming_corpus().await {
                Ok((rules, entries, _)) => {
                    let bundle = build_naming_bundle_from_entries(
                        rules,
                        &entries,
                        Utc::now().to_rfc3339(),
                        client_etag,
                    );
                    (StatusCode::OK, Json(bundle)).into_response()
                }
                Err(err) => sage_error_response(err),
            }
        }
        "getPreviewShell" | "previewShell" => {
            let client_etag = parsed
                .params
                .get("etag")
                .filter(|s| !s.is_empty())
                .map(String::as_str)
                .or_else(|| {
                    query
                        .get("etag")
                        .filter(|s| !s.is_empty())
                        .map(String::as_str)
                })
                .or_else(|| {
                    headers
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .filter(|s| !s.is_empty())
                });

            match state.cached_preview_shell().await {
                Ok((etag, shell_html)) => {
                    let norm = |s: &str| {
                        s.trim()
                            .trim_start_matches("W/")
                            .trim_matches('"')
                            .to_owned()
                    };
                    let not_modified = !etag.is_empty()
                        && client_etag.is_some_and(|c| !c.is_empty() && norm(c) == norm(&etag));
                    let body = json!({
                        "etag": etag,
                        "notModified": not_modified,
                        "generatedAt": Utc::now().to_rfc3339(),
                        "shellHtml": if not_modified { None } else { shell_html },
                    });
                    (StatusCode::OK, Json(body)).into_response()
                }
                Err(err) => sage_error_response(err),
            }
        }
        "getPublishMonitorRuns" => {
            let param = |k: &str| {
                parsed
                    .params
                    .get(k)
                    .or_else(|| query.get(k))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            };
            let limit = param("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 100);
            let pm_query = PublishMonitorQuery {
                scope: param("scope").unwrap_or_else(|| "all".into()),
                channel: param("channel"),
                status: param("status"),
                search: param("search"),
                slug: param("slug"),
                limit,
            };
            match state
                .store
                .get_publish_monitor_runs(&author.db_user_id, &author.sap_id, pm_query)
                .await
            {
                Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        "getPublishMonitorRunDetail" => {
            let run_id = parsed
                .params
                .get("runId")
                .or_else(|| query.get("runId"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let Some(rid) = run_id else {
                return sage_error_response(SageDbError::BadRequest("runId is required".into()));
            };
            match state.store.get_publish_monitor_run_detail(rid).await {
                Ok(detail) => (StatusCode::OK, Json(detail)).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        other => sage_error_response(SageDbError::NotFound(format!(
            "Unknown AuthorSageService GET resource: {other}"
        ))),
    }
}

/// `POST /author/{segment}` — OData V4 unbound actions (bare or `AuthorSageService.`-qualified).
pub async fn author_post_handler(
    State(state): State<SageAppState>,
    Path(segment): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let author = match authenticate_author(
        &headers,
        state.jwt_backend.as_ref(),
        state.keyring.as_ref(),
        &state.store,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let parsed = parse_odata_segment(&segment);
    match parsed.name.as_str() {
        "isSlugAvailable" => {
            let Some(slug) = body
                .get("slug")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return sage_error_response(SageDbError::BadRequest(
                    "slug must be a non-empty string".into(),
                ));
            };
            match state.store.is_slug_available(slug).await {
                Ok(available) => {
                    (StatusCode::OK, Json(json!({ "value": available }))).into_response()
                }
                Err(err) => sage_error_response(err),
            }
        }
        "reviewTutorial" => {
            let Some(tid) = body
                .get("tutorialId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return sage_error_response(SageDbError::BadRequest(
                    "tutorialId is required".into(),
                ));
            };
            match state.store.review_tutorial(&author.db_user_id, tid).await {
                Ok(res) => (StatusCode::OK, Json(res)).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        "snoozeTutorial" => {
            let Some(tid) = body
                .get("tutorialId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return sage_error_response(SageDbError::BadRequest(
                    "tutorialId is required".into(),
                ));
            };
            let Some(days) = body.get("days").and_then(Value::as_i64) else {
                return sage_error_response(SageDbError::BadRequest(
                    "days must be an integer between 1 and 365".into(),
                ));
            };
            if !(1..=365).contains(&days) {
                return sage_error_response(SageDbError::BadRequest(
                    "days must be between 1 and 365".into(),
                ));
            }
            match state
                .store
                .snooze_tutorial(&author.db_user_id, tid, days as i32)
                .await
            {
                Ok(res) => (StatusCode::OK, Json(res)).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        "lookupNaming" => {
            let Some(query) = body
                .get("query")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return sage_error_response(SageDbError::BadRequest(
                    "query must be a non-empty string".into(),
                ));
            };
            let limit = body.get("limit").and_then(Value::as_u64).unwrap_or(15) as usize;
            match state.cached_naming_corpus().await {
                Ok((_, entries, _)) => {
                    let hits = lookup_naming_terms(&entries, query, limit, true);
                    (StatusCode::OK, Json(json!({ "value": hits }))).into_response()
                }
                Err(err) => sage_error_response(err),
            }
        }
        "auditMarkdownNaming" => {
            let Some(markdown) = body.get("markdown").and_then(Value::as_str) else {
                return sage_error_response(SageDbError::BadRequest(
                    "markdown must be a string".into(),
                ));
            };
            if markdown.is_empty() {
                return (StatusCode::OK, Json(json!({ "value": [] }))).into_response();
            }
            match state.cached_naming_corpus().await {
                Ok((_, _, auditor)) => {
                    let diags = auditor.audit(markdown);
                    (StatusCode::OK, Json(json!({ "value": diags }))).into_response()
                }
                Err(err) => sage_error_response(err),
            }
        }
        "hydrateRulesVr" => {
            let Some(slug) = body
                .get("slug")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return sage_error_response(SageDbError::BadRequest("slug is required".into()));
            };
            let content = match body.get("rulesVrContent") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return sage_error_response(SageDbError::BadRequest(
                        "rulesVrContent must be a string or null".into(),
                    ));
                }
            };
            match state
                .store
                .hydrate_rules_vr(&author.db_user_id, &slug.to_ascii_lowercase(), content)
                .await
            {
                Ok(res) => (StatusCode::OK, Json(res)).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        "saveRulesVrAnswers" => {
            let Some(slug) = body
                .get("slug")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return sage_error_response(SageDbError::BadRequest("slug is required".into()));
            };
            let Some(content) = body.get("rulesVrContent").and_then(Value::as_str) else {
                return sage_error_response(SageDbError::BadRequest(
                    "rulesVrContent string is required".into(),
                ));
            };
            match state
                .store
                .save_rules_vr_answers(&author.db_user_id, &slug.to_ascii_lowercase(), content)
                .await
            {
                Ok(res) => (StatusCode::OK, Json(res)).into_response(),
                Err(err) => sage_error_response(err),
            }
        }
        other => sage_error_response(SageDbError::NotFound(format!(
            "Unknown AuthorSageService POST action: {other}"
        ))),
    }
}
