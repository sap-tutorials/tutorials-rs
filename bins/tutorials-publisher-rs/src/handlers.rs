//! HTTP handlers implementing the `/content/publish/*`, `/content/images/backfill`,
//! and `/health/ready` endpoints with drop-in parity to `tutorials-ims`.

use crate::auth::{ApiKeyVerifier, AuthCheck};
use crate::binary_batch::{BINARY_BATCH_CONTENT_TYPE, decode_binary_batch};
use axum::body::Bytes;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use tutorials_catalog_html::{render_channels_batch, render_concepts_batch, render_topics_batch};
use tutorials_images::{
    BackfillConfig, BackfillSummary, BackfillWorker, GitHubAuth, GitHubTokenProvider, ImageRef,
    MAX_IMAGE_BYTES, extract_img_cdn_urls,
};
use tutorials_parser::{
    Channel, ComposeOptions, LintSeverity, compose_tutorial, lint_tutorial_markdown,
    registered_directive_names,
};
use tutorials_publish_db::{
    AppendBatchInput, BeginSessionInput, CommitSessionInput, FileEntry, PublishDbError,
    PublishMonitorLogEntry, PublishMonitorRunInput, PublishStore, StepMetadata,
    TutorialMetadataInput,
};
use tutorials_renderer::{
    LlmsCategoryCount, LlmsIndexInput, LlmsTutorialEntry, RelatedTutorialCard, SitemapEntry,
    SitemapKind, TutorialAssetManifest, TutorialRenderOptions, find_unrendered_artifacts,
    generate_llms_full_txt, generate_llms_txt, generate_sitemap_xml, render_rules_vr_script_tag,
    render_standalone_preview_html, render_tutorial_full_doc,
};
use tutorials_shell::{compute_phase_token, shell_hash};
use tutorials_webhook::{
    ALLOWED_GITHUB_OWNER, DeliveryReplayCache, GITHUB_SIGNATURE_PREFIX, GitHubSourceFetcher,
    RebuildScope, is_allowed_github_owner, is_allowed_prod_branch, is_contribution_repo,
    is_valid_delivery_id, parse_github_push_webhook, parse_repository_dispatch,
    strip_contribution_suffix, verify_github_signature_256,
};

/// Batch size when flushing server-rendered concept/topic/channel BLOBs into the open session.
const RENDER_FLUSH_BATCH_SIZE: usize = 50;

/// Shared application state for the Axum router.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn PublishStore>,
    pub auth: ApiKeyVerifier,
    pub concept_phase_delta: bool,
    pub edge_invalidate_urls: Vec<String>,
    pub http_client: reqwest::Client,
    pub image_ingest_base_url: String,
    pub github_auth: GitHubAuth,
    pub webhook_secret: Option<sap_btp_env::SecretString>,
    pub github_raw_base_url: String,
    pub append_max_body_bytes: usize,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn db_error_response(err: PublishDbError) -> Response {
    let status =
        StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    json_error(status, err.to_string())
}

async fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let header_val = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    match state.auth.verify_bearer(header_val).await {
        AuthCheck::Authorized => Ok(()),
        AuthCheck::NotConfigured => Err(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Content API not configured",
        )),
        AuthCheck::Unauthorized => Err(json_error(StatusCode::UNAUTHORIZED, "Unauthorized")),
    }
}

/// Pre-extraction bearer authentication middleware (MED-14).
///
/// Rejects unauthenticated requests on headers alone BEFORE `DefaultBodyLimit`, `Bytes`, or
/// `Json` extractors ever poll or buffer 50–100 MiB request bodies.
pub async fn require_bearer_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(resp) = require_auth(&state, req.headers()).await {
        return resp;
    }
    next.run(req).await
}

/// Pre-extraction header gate for `/content/webhook/tutorial-updated` (MED-14).
///
/// Requires either a valid `Authorization: Bearer <CONTENT_API_KEY>` header OR (when
/// `webhook_secret` is configured) a syntactically well-formed `X-Hub-Signature-256` header
/// before buffering the webhook payload to verify HMAC.
pub async fn require_webhook_preauth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let has_plausible_hmac = state.webhook_secret.is_some()
        && req
            .headers()
            .get("x-hub-signature-256")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().strip_prefix(GITHUB_SIGNATURE_PREFIX))
            .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));

    if !has_plausible_hmac && let Err(resp) = require_auth(&state, req.headers()).await {
        return resp;
    }
    next.run(req).await
}

/// `GET /health/ready` — verifies HANA pool / store readiness and reports build provenance.
pub async fn health_ready(State(state): State<AppState>) -> Response {
    match state.store.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "service": "tutorials-publisher-rs",
                "namespace": state.store.config().namespace,
                "version": env!("CARGO_PKG_VERSION"),
                "releaseTag": env!("TUTORIALS_RS_RELEASE_TAG"),
                "buildSha": env!("TUTORIALS_RS_BUILD_SHA"),
                "directiveCount": registered_directive_names().len(),
            })),
        )
            .into_response(),
        Err(err) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("readiness check failed: {err}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginRequest {
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub hugo_version: Option<String>,
    #[serde(default)]
    pub expected_slug_count: usize,
}

/// `POST /content/publish/begin`
pub async fn begin_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BeginRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let initiator = headers
        .get("x-initiator")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("publish-script")
        .to_owned();

    let input = BeginSessionInput {
        trigger: body.trigger.unwrap_or_else(|| "unknown".into()),
        hugo_version: body.hugo_version,
        expected_slug_count: body.expected_slug_count,
        initiator,
    };
    match state.store.begin_session(input).await {
        Ok(out) => (StatusCode::CREATED, Json(out)).into_response(),
        Err(err) => db_error_response(err),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonAppendRequest {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    files: HashMap<String, String>,
    #[serde(default)]
    metadata: HashMap<String, Value>,
    #[serde(default)]
    body_texts: HashMap<String, String>,
    #[serde(default)]
    branch_specs: HashMap<String, Value>,
    #[serde(default)]
    sources: HashMap<String, String>,
    #[serde(default)]
    source_commits: HashMap<String, String>,
    #[serde(default)]
    source_repos: HashMap<String, String>,
}

fn parse_metadata_map(raw: HashMap<String, Value>) -> Vec<TutorialMetadataInput> {
    let mut out = Vec::with_capacity(raw.len());
    for (slug, mut val) in raw {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("slug".to_owned())
                .or_insert_with(|| Value::String(slug.clone()));
            obj.entry("title".to_owned())
                .or_insert_with(|| Value::String(slug.clone()));
        }
        if let Ok(parsed) = serde_json::from_value::<TutorialMetadataInput>(val) {
            out.push(parsed);
        }
    }
    out
}

/// `POST /content/publish/append`
///
/// Accepts both:
/// - `application/json` (drop-in compatibility with `scripts/publish-content.ts`)
/// - `application/x-tutorials-batch-bin` (`TPB1` zero-base64 binary framing)
pub async fn append_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if body.len() > state.append_max_body_bytes {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Append payload exceeds limit",
        );
    }

    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");

    let input = if content_type.starts_with(BINARY_BATCH_CONTENT_TYPE) {
        let decoded = match decode_binary_batch(&body) {
            Ok(d) => d,
            Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
        };
        if decoded.session_id.trim().is_empty() {
            return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
        }
        let files = decoded
            .entries
            .into_iter()
            .map(|e| FileEntry {
                slug: e.slug,
                gzipped_html: e.gzipped_html,
                gzipped_source: e.gzipped_source,
                source_commit: e.source_commit,
                source_repo: e.source_repo,
                body_hash: e.body_hash,
            })
            .collect();
        AppendBatchInput {
            session_id: decoded.session_id,
            files,
            metadata: parse_metadata_map(decoded.metadata),
            body_texts: decoded.body_texts,
            branch_specs: decoded.branch_specs,
            is_server_render: false,
        }
    } else {
        let req: JsonAppendRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(err) => return json_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        };
        if req.session_id.trim().is_empty() {
            return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
        }
        let mut files = Vec::with_capacity(req.files.len());
        for (slug, b64_html) in req.files {
            let gzipped_html = match BASE64.decode(b64_html.trim()) {
                Ok(b) => b,
                Err(err) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        format!("Invalid base64 HTML for slug '{slug}': {err}"),
                    );
                }
            };
            let gzipped_source = match req.sources.get(&slug) {
                Some(b64_src) => match BASE64.decode(b64_src.trim()) {
                    Ok(b) => Some(b),
                    Err(err) => {
                        return json_error(
                            StatusCode::BAD_REQUEST,
                            format!("Invalid base64 source for slug '{slug}': {err}"),
                        );
                    }
                },
                None => None,
            };
            files.push(FileEntry {
                source_commit: req.source_commits.get(&slug).cloned(),
                source_repo: req.source_repos.get(&slug).cloned(),
                slug,
                gzipped_html,
                gzipped_source,
                body_hash: None,
            });
        }
        AppendBatchInput {
            session_id: req.session_id,
            files,
            metadata: parse_metadata_map(req.metadata),
            body_texts: req.body_texts,
            branch_specs: req.branch_specs,
            is_server_render: false,
        }
    };

    match state.store.append_batch(input).await {
        Ok(out) => (StatusCode::ACCEPTED, Json(out)).into_response(),
        Err(err) => db_error_response(err),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionOnlyRequest {
    #[serde(default)]
    pub session_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RenderConceptsResponse {
    concepts_seen: usize,
    concepts_changed: usize,
    concepts_skipped: usize,
    concepts_errored: usize,
    concepts_recomposed: usize,
    phase_skipped: bool,
    concept_phase_token: Option<String>,
    duration_ms: u64,
}

async fn flush_rendered_blobs(
    store: &Arc<dyn PublishStore>,
    session_id: &str,
    blobs: Vec<tutorials_catalog_html::RenderedBlob>,
) -> Result<(), PublishDbError> {
    for chunk in blobs.chunks(RENDER_FLUSH_BATCH_SIZE) {
        let files = chunk
            .iter()
            .map(|b| FileEntry {
                slug: b.key.clone(),
                gzipped_html: b.gzipped_html.clone(),
                gzipped_source: None,
                source_commit: None,
                source_repo: None,
                body_hash: Some(b.body_hash.clone()),
            })
            .collect();
        store
            .append_batch(AppendBatchInput {
                session_id: session_id.to_owned(),
                files,
                metadata: vec![],
                body_texts: HashMap::new(),
                branch_specs: HashMap::new(),
                is_server_render: true,
            })
            .await?;
    }
    Ok(())
}

async fn load_effective_shell(
    store: &Arc<dyn PublishStore>,
    session_id: &str,
) -> Result<Option<tutorials_shell::ParsedShell>, PublishDbError> {
    if let Some((_, session_shell)) = store.load_session_shell(session_id).await? {
        return Ok(Some(session_shell));
    }
    Ok(store.load_active_shell().await?.map(|(_, s)| s))
}

/// `POST /content/publish/render-concepts`
///
/// Parallel `rayon` concept renderer with Level-1 phase-token skip AND Level-2
/// per-concept `bodyHash` delta skip (#2802 Finding 1, #3138).
pub async fn render_concepts_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SessionOnlyRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if body.session_id.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
    }

    let started = Instant::now();
    let shell = match load_effective_shell(&state.store, &body.session_id).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "render-concepts: shell unavailable — __shell__ sidecar not yet published",
            );
        }
        Err(err) => return db_error_response(err),
    };

    let prior_tokens = state
        .store
        .load_prior_manifest_tokens()
        .await
        .unwrap_or_default();
    let current_shell_hash = shell_hash(&shell);
    let shell_unchanged =
        prior_tokens.prior_shell_hash.as_deref() == Some(current_shell_hash.as_str());
    let carry_forward_active = !state.store.config().delta_skip_carry_forward;

    // Level-1 phase-token skip (fail-open on digest error).
    let resolved_phase_token = match state.store.compute_concept_input_digest().await {
        Ok(digest) => Some(compute_phase_token(&digest, &shell)),
        Err(err) => {
            warn!(error = %err, "concept input digest failed (fail-open to full render)");
            None
        }
    };

    if state.concept_phase_delta
        && carry_forward_active
        && let (Some(prior_tok), Some(curr_tok)) = (
            prior_tokens.concept_phase_token.as_deref(),
            resolved_phase_token.as_deref(),
        )
        && prior_tok == curr_tok
    {
        return (
            StatusCode::OK,
            Json(RenderConceptsResponse {
                concepts_seen: 0,
                concepts_changed: 0,
                concepts_skipped: 0,
                concepts_errored: 0,
                concepts_recomposed: 0,
                phase_skipped: true,
                concept_phase_token: resolved_phase_token,
                duration_ms: started.elapsed().as_millis() as u64,
            }),
        )
            .into_response();
    }

    let prior_hashes = match state.store.load_prior_hashes("concept-").await {
        Ok(h) => h,
        Err(err) => return db_error_response(err),
    };
    let concepts = match state.store.load_published_concepts().await {
        Ok(c) => c,
        Err(err) => return db_error_response(err),
    };

    // Run CPU-bound parallel rayon render off the Tokio async worker pool.
    let render_result = tokio::task::spawn_blocking(move || {
        render_concepts_batch(&concepts, &shell, &prior_hashes, shell_unchanged)
    })
    .await;

    let outcome = match render_result {
        Ok(Ok(o)) => o,
        Ok(Err(err)) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("concept render task panicked: {err}"),
            );
        }
    };

    if let Err(err) = flush_rendered_blobs(&state.store, &body.session_id, outcome.blobs).await {
        return db_error_response(err);
    }

    (
        StatusCode::OK,
        Json(RenderConceptsResponse {
            concepts_seen: outcome.seen,
            concepts_changed: outcome.changed,
            concepts_skipped: outcome.skipped,
            concepts_errored: outcome.errored,
            concepts_recomposed: outcome.recomposed,
            phase_skipped: false,
            concept_phase_token: resolved_phase_token,
            duration_ms: started.elapsed().as_millis() as u64,
        }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RenderTopicsResponse {
    topics_seen: usize,
    topics_changed: usize,
    topics_skipped: usize,
    topics_errored: usize,
    duration_ms: u64,
}

/// `POST /content/publish/render-topics`
pub async fn render_topics_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SessionOnlyRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if body.session_id.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
    }

    let started = Instant::now();
    let shell = match load_effective_shell(&state.store, &body.session_id).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "render-topics: shell unavailable — __shell__ sidecar not yet published",
            );
        }
        Err(err) => return db_error_response(err),
    };
    let prior_tokens = state
        .store
        .load_prior_manifest_tokens()
        .await
        .unwrap_or_default();
    let shell_unchanged =
        prior_tokens.prior_shell_hash.as_deref() == Some(shell_hash(&shell).as_str());

    let prior_hashes = match state.store.load_prior_hashes("topic-").await {
        Ok(h) => h,
        Err(err) => return db_error_response(err),
    };
    let topics = match state.store.load_live_topics().await {
        Ok(t) => t,
        Err(err) => return db_error_response(err),
    };

    let render_result = tokio::task::spawn_blocking(move || {
        render_topics_batch(&topics, &shell, &prior_hashes, shell_unchanged)
    })
    .await;

    let outcome = match render_result {
        Ok(Ok(o)) => o,
        Ok(Err(err)) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("topic render task panicked: {err}"),
            );
        }
    };

    if let Err(err) = flush_rendered_blobs(&state.store, &body.session_id, outcome.blobs).await {
        return db_error_response(err);
    }

    (
        StatusCode::OK,
        Json(RenderTopicsResponse {
            topics_seen: outcome.seen,
            topics_changed: outcome.changed,
            topics_skipped: outcome.skipped,
            topics_errored: outcome.errored,
            duration_ms: started.elapsed().as_millis() as u64,
        }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RenderChannelsResponse {
    channels_seen: usize,
    channels_changed: usize,
    channels_skipped: usize,
    channels_errored: usize,
    duration_ms: u64,
}

/// `POST /content/publish/render-channels`
pub async fn render_channels_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SessionOnlyRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if body.session_id.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
    }

    let started = Instant::now();
    let shell = match load_effective_shell(&state.store, &body.session_id).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "render-channels: shell unavailable — __shell__ sidecar not yet published",
            );
        }
        Err(err) => return db_error_response(err),
    };
    let prior_tokens = state
        .store
        .load_prior_manifest_tokens()
        .await
        .unwrap_or_default();
    let shell_unchanged =
        prior_tokens.prior_shell_hash.as_deref() == Some(shell_hash(&shell).as_str());

    let prior_hashes = match state.store.load_prior_hashes("channel-").await {
        Ok(h) => h,
        Err(err) => return db_error_response(err),
    };
    let channels = match state.store.load_published_channels().await {
        Ok(c) => c,
        Err(err) => return db_error_response(err),
    };

    let render_result = tokio::task::spawn_blocking(move || {
        render_channels_batch(&channels, &shell, &prior_hashes, shell_unchanged)
    })
    .await;

    let outcome = match render_result {
        Ok(Ok(o)) => o,
        Ok(Err(err)) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("channel render task panicked: {err}"),
            );
        }
    };

    if let Err(err) = flush_rendered_blobs(&state.store, &body.session_id, outcome.blobs).await {
        return db_error_response(err);
    }

    (
        StatusCode::OK,
        Json(RenderChannelsResponse {
            channels_seen: outcome.seen,
            channels_changed: outcome.changed,
            channels_skipped: outcome.skipped,
            channels_errored: outcome.errored,
            duration_ms: started.elapsed().as_millis() as u64,
        }),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRequest {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub allow_revert_slugs: Vec<String>,
    #[serde(default)]
    pub pipeline_token: Option<String>,
    #[serde(default)]
    pub concept_phase_token: Option<String>,
}

/// `POST /content/publish/commit`
pub async fn commit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CommitRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if body.session_id.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
    }

    let input = CommitSessionInput {
        session_id: body.session_id,
        allow_revert_slugs: body.allow_revert_slugs,
        pipeline_token: body.pipeline_token,
        concept_phase_token: body.concept_phase_token,
    };

    let out = match state.store.commit_session(input).await {
        Ok(o) => o,
        Err(err) => return db_error_response(err),
    };

    if !out.already_active && !state.edge_invalidate_urls.is_empty() {
        let client = state.http_client.clone();
        let urls = state.edge_invalidate_urls.clone();
        let version = out.version;
        tokio::spawn(async move {
            for url in urls {
                match client
                    .post(&url)
                    .timeout(Duration::from_secs(3))
                    .json(&json!({ "version": version }))
                    .send()
                    .await
                {
                    Ok(resp) => {
                        info!(url = %url, status = %resp.status(), version, "notified cap-edge-rs invalidation");
                    }
                    Err(err) => {
                        warn!(url = %url, error = %err, "fail-open edge invalidation notification failed");
                    }
                }
            }
        });
    }

    if out.already_active {
        return (
            StatusCode::OK,
            Json(json!({
                "version": out.version,
                "fileCount": out.file_count,
                "totalSizeBytes": out.total_size_bytes,
                "durationMs": out.duration_ms,
                "freshSlugs": [],
                "alreadyActive": true,
            })),
        )
            .into_response();
    }

    (StatusCode::OK, Json(out)).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbortRequest {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST /content/publish/abort`
pub async fn abort_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AbortRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if body.session_id.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "sessionId is required");
    }
    match state
        .store
        .abort_session(&body.session_id, body.reason.as_deref())
        .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "aborted": true }))).into_response(),
        Err(err) => db_error_response(err),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageBackfillRequest {
    #[serde(default)]
    pub items: Vec<ImageRef>,
    #[serde(default)]
    pub html_by_slug: HashMap<String, String>,
    #[serde(default)]
    pub target_ingest_base_url: Option<String>,
    #[serde(default)]
    pub concurrency: Option<usize>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /content/images/backfill` — concurrent Rust GitHub→ingest image backfill.
pub async fn backfill_images_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ImageBackfillRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }

    let Some(api_key) = state.auth.resolve_key().await else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Content API not configured",
        );
    };

    let target_url = body
        .target_ingest_base_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| state.image_ingest_base_url.clone());

    if target_url.trim().is_empty() && !body.dry_run {
        return json_error(
            StatusCode::BAD_REQUEST,
            "targetIngestBaseUrl or IMAGE_INGEST_BASE_URL is required",
        );
    }

    let mut items = body.items;
    for (slug, html) in body.html_by_slug {
        items.extend(extract_img_cdn_urls(&html, &slug));
    }

    let config = BackfillConfig {
        target_ingest_base_url: target_url,
        api_key,
        concurrency: body.concurrency.unwrap_or(12),
        force: body.force,
        dry_run: body.dry_run,
        request_timeout_secs: 30,
        max_image_bytes: MAX_IMAGE_BYTES,
    };

    let worker = match BackfillWorker::new(config, state.github_auth.clone()) {
        Ok(w) => w,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    let summary: BackfillSummary = worker.backfill(items).await;
    (StatusCode::OK, Json(summary)).into_response()
}

/// `POST /content/webhook/tutorial-updated` (#3529) — server-side GitHub webhook /
/// `repository_dispatch` ingestion for single-slug and delta rebuilds.
///
/// Accepts EITHER `X-Hub-Signature-256` HMAC-SHA-256 (when `GITHUB_WEBHOOK_SECRET` is configured)
/// OR `Authorization: Bearer <CONTENT_API_KEY>`.
///
/// Optional query parameter `?dryRun=true` runs fetch + parse + lint + zero-Hugo render without
/// opening or committing a HANA publish session.
pub async fn webhook_tutorial_updated_handler(
    State(state): State<AppState>,
    Extension(replay_cache): Extension<Arc<DeliveryReplayCache>>,
    Query(query_params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let dry_run = matches!(
        query_params
            .get("dryRun")
            .or_else(|| query_params.get("dry_run"))
            .map(String::as_str),
        Some("true" | "1")
    );
    let sig_header = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    let hmac_ok = state
        .webhook_secret
        .as_ref()
        .is_some_and(|secret| verify_github_signature_256(secret.expose(), &body, sig_header));

    if !hmac_ok && let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }

    let started = Instant::now();
    let gh_event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("repository_dispatch");
    let is_push = gh_event.eq_ignore_ascii_case("push");

    // HIGH-06: Bounded `X-GitHub-Delivery` + signed-payload replay defense.
    let raw_delivery = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if is_push && raw_delivery.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Missing required X-GitHub-Delivery header on push webhook",
        );
    }
    if let Some(delivery_id) = raw_delivery {
        if !is_valid_delivery_id(delivery_id) {
            return json_error(StatusCode::BAD_REQUEST, "Invalid X-GitHub-Delivery header");
        }
        if !replay_cache.check_and_record(&format!("delivery:{delivery_id}")) {
            return json_error(StatusCode::CONFLICT, "Duplicate webhook delivery ID");
        }
    }
    if hmac_ok
        && let Some(sig) = sig_header
        && !replay_cache.check_and_record(&format!("hmac:{}", sig.trim()))
    {
        return json_error(StatusCode::CONFLICT, "Replayed webhook signature");
    }

    let event = if is_push {
        parse_github_push_webhook(&body)
    } else {
        parse_repository_dispatch(&body)
    };
    let event = match event {
        Ok(e) => e,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };

    // HIGH-06: Enforce `sap-tutorials` owner allowlist, case-insensitive `-Contribution` block
    // on public targets, and default branch (`main`/`master`) on `prod` publishes BEFORE any
    // response or GitHub source fetch!
    if !is_allowed_github_owner(&event.repository) {
        return json_error(
            StatusCode::FORBIDDEN,
            format!(
                "Repository '{}' is not owned by allowlisted organization '{ALLOWED_GITHUB_OWNER}'",
                event.repository
            ),
        );
    }
    if event.environment != "qa" && is_contribution_repo(&event.repository) {
        return json_error(
            StatusCode::FORBIDDEN,
            "Contribution repositories cannot publish to public targets",
        );
    }
    if event.environment == "prod" && !is_allowed_prod_branch(&event.branch) {
        return json_error(
            StatusCode::FORBIDDEN,
            format!(
                "Production publishes require default branch (main or master); got '{}'",
                event.branch
            ),
        );
    }

    let slugs = match event.scope {
        RebuildScope::Full => {
            return (
                StatusCode::ACCEPTED,
                Json(json!({
                    "mode": "full-deferred",
                    "repository": event.repository,
                    "branch": event.branch,
                    "sha": event.sha,
                    "environment": event.environment,
                    "deletedSlugs": event.deleted_slugs,
                    "snippetFiles": event.snippet_files,
                    "durationMs": started.elapsed().as_millis() as u64,
                })),
            )
                .into_response();
        }
        RebuildScope::SlugTargeted(s) => s,
    };

    // HIGH-06: Verify repository (and default branch on prod) matches `RepoCatalog` owner for
    // every targeted/deleted slug when catalog records exist!
    let mut catalog_check_slugs: Vec<String> = slugs.clone();
    catalog_check_slugs.extend(event.deleted_slugs.iter().cloned());
    let catalog_entries = match state
        .store
        .load_repo_catalog_entries(&catalog_check_slugs)
        .await
    {
        Ok(entries) => entries,
        Err(err) => return db_error_response(err),
    };
    if let Err(msg) = verify_slug_catalog_ownership(
        &event.repository,
        &event.branch,
        &event.environment,
        &catalog_check_slugs,
        &catalog_entries,
    ) {
        return json_error(StatusCode::FORBIDDEN, msg);
    }

    let token_provider = match GitHubTokenProvider::new(state.github_auth.clone()) {
        Ok(p) => Arc::new(p),
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let fetcher = match GitHubSourceFetcher::with_raw_base_url(
        token_provider,
        state.github_raw_base_url.clone(),
    ) {
        Ok(f) => f,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    let channel = if event.environment == "qa" {
        Channel::Qa
    } else {
        Channel::Prod
    };

    let fetched = fetcher
        .fetch_batch(&event.repository, &event.branch, &slugs, true, 6)
        .await;

    let mut processed = Vec::new();
    let mut failed = Vec::new();
    let mut publish_files = Vec::new();
    let mut publish_metadata = Vec::new();
    let mut publish_body_texts = HashMap::new();
    let mut publish_branch_specs = HashMap::new();
    let mut monitor_logs: Vec<PublishMonitorLogEntry> = Vec::new();

    // Load active __shell__ and live fingerprinted tutorial asset manifest once!
    let active_shell = state
        .store
        .load_active_shell()
        .await
        .ok()
        .flatten()
        .map(|(_, s)| s);
    let assets = match state.store.load_reference_tutorial_html().await {
        Ok(Some(ref_html)) => TutorialAssetManifest::from_reference_html(&ref_html),
        _ => TutorialAssetManifest::default(),
    };
    let render_opts = TutorialRenderOptions {
        assets,
        ..TutorialRenderOptions::default()
    };

    for item in fetched {
        match item {
            Ok(src) => {
                let compose_opts = ComposeOptions {
                    slug: src.slug.clone(),
                    channel,
                    repo_name: Some(src.repository.clone()),
                    branch: Some(src.branch.clone()),
                    allow_preview_data_urls: false,
                };
                let lint_findings = lint_tutorial_markdown(
                    &src.slug,
                    &format!("tutorials/{}/{}.md", src.slug, src.slug),
                    &src.markdown,
                    channel,
                );
                match compose_tutorial(&src.markdown, src.rules_vr.as_deref(), &compose_opts) {
                    Ok(composed) => {
                        let mut rendered_zero_hugo = false;
                        if let Some(ref shell) = active_shell {
                            let related_tutorials: Vec<RelatedTutorialCard> = state
                                .store
                                .load_related_tutorials(
                                    &composed.slug,
                                    composed.frontmatter.primary_tag.as_deref(),
                                    3,
                                )
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|(slug, title, time_minutes)| RelatedTutorialCard {
                                    slug,
                                    title,
                                    time_minutes,
                                })
                                .collect();
                            let slug_render_opts = TutorialRenderOptions {
                                related_tutorials,
                                ..render_opts.clone()
                            };
                            let doc = render_tutorial_full_doc(&composed, shell, &slug_render_opts);
                            let unrendered = find_unrendered_artifacts(&doc.full_html);
                            if !unrendered.is_empty() {
                                let reason = format!(
                                    "Fail-closed render guard rejected zero-Hugo publish ({}); falling back to Hugo",
                                    unrendered.join(", ")
                                );
                                warn!(slug = %composed.slug, %reason, "zero-Hugo render guard triggered");
                                monitor_logs.push(PublishMonitorLogEntry {
                                    phase: "validate".into(),
                                    level: "ERROR".into(),
                                    slug: Some(composed.slug.clone()),
                                    message: reason.clone(),
                                    details: None,
                                });
                                failed.push(json!({
                                    "slug": composed.slug,
                                    "stage": "render-guard",
                                    "error": reason,
                                    "artifacts": unrendered,
                                }));
                            } else if let (Ok(gz_html), Ok(gz_src)) = (
                                gzip_bytes(doc.full_html.as_bytes()),
                                gzip_bytes(src.markdown.as_bytes()),
                            ) {
                                publish_files.push(FileEntry {
                                    slug: composed.slug.clone(),
                                    gzipped_html: gz_html,
                                    gzipped_source: Some(gz_src),
                                    source_commit: Some(event.sha.clone()),
                                    source_repo: Some(src.repository.clone()),
                                    body_hash: Some(doc.body_hash),
                                });
                                publish_body_texts.insert(composed.slug.clone(), doc.body_text);
                                if let Some(ref bs) = composed.branch_specs
                                    && let Ok(val) = serde_json::to_value(bs)
                                {
                                    publish_branch_specs.insert(composed.slug.clone(), val);
                                }
                                publish_metadata.push(TutorialMetadataInput {
                                    slug: composed.slug.clone(),
                                    title: composed.frontmatter.title.clone(),
                                    description: Some(composed.frontmatter.description.clone()),
                                    experience_tag: Some(composed.frontmatter.level.clone()),
                                    primary_tag: composed.frontmatter.primary_tag.clone(),
                                    time_to_complete: composed.frontmatter.time,
                                    step_count: Some(composed.steps.len() as i32),
                                    optional_steps: None,
                                    visibility: None,
                                    status: Some("ACTIVE".into()),
                                    author_name: composed.frontmatter.author_name.clone(),
                                    author_profile: composed.frontmatter.author_profile.clone(),
                                    author_email: None,
                                    contributors: vec![],
                                    steps: composed
                                        .steps
                                        .iter()
                                        .map(|s| StepMetadata {
                                            step_number: s.number as i32,
                                            title: s.title.clone(),
                                            duration: s.time_minutes.map(|m| m as i32),
                                            validation_type: None,
                                        })
                                        .collect(),
                                    variables: if composed.frontmatter.variables.is_empty() {
                                        None
                                    } else {
                                        serde_json::to_value(&composed.frontmatter.variables).ok()
                                    },
                                });
                                rendered_zero_hugo = true;
                            }
                        }

                        for finding in &lint_findings {
                            if matches!(
                                finding.severity,
                                LintSeverity::Error | LintSeverity::Warning
                            ) && monitor_logs.len() < 150
                            {
                                monitor_logs.push(PublishMonitorLogEntry {
                                    phase: "validate".into(),
                                    level: "WARN".into(),
                                    slug: Some(composed.slug.clone()),
                                    message: format!(
                                        "[{}] line {}: {}",
                                        finding.rule, finding.line, finding.message
                                    ),
                                    details: if finding.excerpt.is_empty() {
                                        None
                                    } else {
                                        Some(finding.excerpt.clone())
                                    },
                                });
                            }
                        }

                        processed.push(json!({
                            "slug": composed.slug,
                            "title": composed.frontmatter.title,
                            "parserVersion": composed.parser_version,
                            "stepCount": composed.steps.len(),
                            "markdownSha256": src.markdown_sha256,
                            "hasBranchSpecs": composed.branch_specs.is_some(),
                            "hasRulesVr": composed.rules_vr.is_some(),
                            "renderedZeroHugo": rendered_zero_hugo,
                            "warnings": composed.warnings,
                            "lintFindingCount": lint_findings.len(),
                        }));
                    }
                    Err(err) => {
                        monitor_logs.push(PublishMonitorLogEntry {
                            phase: "validate".into(),
                            level: "ERROR".into(),
                            slug: Some(src.slug.clone()),
                            message: format!("Parse failed: {err}"),
                            details: None,
                        });
                        failed.push(json!({
                            "slug": src.slug,
                            "stage": "parse",
                            "error": err.to_string(),
                        }));
                    }
                }
            }
            Err((slug, err)) => {
                monitor_logs.push(PublishMonitorLogEntry {
                    phase: "fetch".into(),
                    level: "ERROR".into(),
                    slug: Some(slug.clone()),
                    message: format!("Source fetch failed: {err}"),
                    details: None,
                });
                failed.push(json!({
                    "slug": slug,
                    "stage": "fetch",
                    "error": err.to_string(),
                }));
            }
        }
    }

    // Zero-Hugo server-side auto-publish when __shell__ is available, not dryRun, and all targeted slugs parsed cleanly!
    let mut published_version: Option<i32> = None;
    let mut publish_error: Option<String> = None;
    if !dry_run && failed.is_empty() && !publish_files.is_empty() {
        let begin_res = state
            .store
            .begin_session(BeginSessionInput {
                trigger: format!("webhook/{}@{}", event.repository, event.sha),
                hugo_version: Some("tutorials-renderer-rs".into()),
                expected_slug_count: publish_files.len(),
                initiator: format!("webhook/{}", event.actor),
            })
            .await;

        match begin_res {
            Ok(begin) => {
                let append_res = state
                    .store
                    .append_batch(AppendBatchInput {
                        session_id: begin.session_id.clone(),
                        files: publish_files,
                        metadata: publish_metadata,
                        body_texts: publish_body_texts,
                        branch_specs: publish_branch_specs,
                        is_server_render: false,
                    })
                    .await;

                match append_res {
                    Ok(_) => {
                        // Preserve the prior ACTIVE manifest's pipeline_token and
                        // concept_phase_token so a zero-Hugo single/multi-slug webhook
                        // does not blank them to NULL and trigger an unnecessary full
                        // re-publish / concept re-render on the next Hugo CI run (#3595).
                        let prior_tokens = state
                            .store
                            .load_prior_manifest_tokens()
                            .await
                            .unwrap_or_default();
                        match state
                            .store
                            .commit_session(CommitSessionInput {
                                session_id: begin.session_id.clone(),
                                allow_revert_slugs: vec![],
                                pipeline_token: prior_tokens.pipeline_token,
                                concept_phase_token: prior_tokens.concept_phase_token,
                            })
                            .await
                        {
                            Ok(committed) => {
                                published_version = Some(committed.version);
                                if !state.edge_invalidate_urls.is_empty() {
                                    let client = state.http_client.clone();
                                    let urls = state.edge_invalidate_urls.clone();
                                    let v = committed.version;
                                    tokio::spawn(async move {
                                        for url in urls {
                                            let _ = client
                                                .post(&url)
                                                .timeout(Duration::from_secs(3))
                                                .json(&json!({ "version": v }))
                                                .send()
                                                .await;
                                        }
                                    });
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "zero-Hugo webhook commit failed; aborting session");
                                publish_error = Some(format!("commit failed: {err}"));
                                let _ = state
                                    .store
                                    .abort_session(&begin.session_id, Some("webhook commit failed"))
                                    .await;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "zero-Hugo webhook append failed; aborting session");
                        publish_error = Some(format!("append failed: {err}"));
                        let _ = state
                            .store
                            .abort_session(&begin.session_id, Some("webhook append failed"))
                            .await;
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "zero-Hugo webhook begin_session failed");
                publish_error = Some(format!("begin failed: {err}"));
            }
        }
    }

    let duration_ms = started.elapsed().as_millis() as u64;

    // Record live ContentPublishRuns + ContentPublishRunLogs so both Admin-UI
    // Content Publish Monitor and SAGE display zero-Hugo webhook runs automatically (#3447).
    let mut publish_monitor_run_id: Option<String> = None;
    if !dry_run {
        let is_success =
            publish_error.is_none() && failed.is_empty() && published_version.is_some();
        let error_count = failed.len() + usize::from(publish_error.is_some());
        if let Some(ref pe) = publish_error {
            monitor_logs.push(PublishMonitorLogEntry {
                phase: "publish".into(),
                level: "ERROR".into(),
                slug: slugs.first().cloned(),
                message: pe.clone(),
                details: None,
            });
        } else if let Some(ver) = published_version {
            monitor_logs.push(PublishMonitorLogEntry {
                phase: "complete".into(),
                level: "INFO".into(),
                slug: None,
                message: format!(
                    "Published {} tutorial(s) zero-Hugo to manifest v{ver} in {duration_ms}ms",
                    processed.len()
                ),
                details: None,
            });
        }

        let synthetic_run_id = match published_version {
            Some(v) => format!("webhook-v{v}"),
            None => {
                let ts_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                format!("webhook-err-{ts_ms}")
            }
        };
        let github_run_id = event.github_run_id.clone().unwrap_or(synthetic_run_id);
        let workflow_name = if event.github_run_id.is_some() {
            "Content Rebuild (Rust Fast-Path)".to_owned()
        } else {
            "Rust Zero-Hugo Webhook Publisher".to_owned()
        };
        let run_status = if is_success { "SUCCESS" } else { "FAILED" };
        let current_phase = if is_success {
            "complete"
        } else if publish_error.is_some() {
            "publish"
        } else {
            "validate"
        };
        let phase_label = if is_success {
            "Completed (Rust zero-Hugo)"
        } else {
            "Failed (Rust webhook)"
        };
        let summary = published_version.map(|v| {
            format!(
                "Zero-Hugo published {} tutorial(s) to v{v} in {duration_ms}ms",
                processed.len()
            )
        });
        let error_summary = publish_error.clone().or_else(|| {
            failed
                .first()
                .and_then(|f| f.get("error").and_then(Value::as_str))
                .map(str::to_owned)
        });
        let initiator = if event.actor.is_empty() {
            "webhook/rust".to_owned()
        } else {
            format!("webhook/{}", event.actor)
        };

        let monitor_input = PublishMonitorRunInput {
            github_run_id,
            github_run_number: event.github_run_number,
            github_run_url: event.github_run_url.clone(),
            workflow_name,
            channel: event.environment.clone(),
            mode: "slug-targeted".into(),
            trigger_event: gh_event.to_owned(),
            trigger_source: "rust-webhook".into(),
            status: run_status.into(),
            progress_pct: if is_success { 100 } else { 75 },
            current_phase: current_phase.into(),
            phase_label: phase_label.into(),
            slugs: slugs.clone(),
            published_count: if is_success {
                processed.len() as i32
            } else {
                0
            },
            error_count: error_count as i32,
            source_repo: if event.repository.is_empty() {
                None
            } else {
                Some(event.repository.clone())
            },
            source_ref: if event.branch.is_empty() {
                None
            } else {
                Some(event.branch.clone())
            },
            pr_number: event.pr_number,
            pr_url: event.pr_url.clone(),
            actor: if event.actor.is_empty() {
                None
            } else {
                Some(event.actor.clone())
            },
            initiator,
            manifest_version: published_version,
            summary,
            error_summary,
            duration_ms: duration_ms.min(i32::MAX as u64) as i32,
            logs: monitor_logs,
        };

        match state.store.record_publish_monitor_run(monitor_input).await {
            Ok(id) if !id.is_empty() => publish_monitor_run_id = Some(id),
            Ok(_) => {}
            Err(err) => {
                warn!(error = %err, "failed to record ContentPublishRuns entry (non-fatal)")
            }
        }
    }

    let status = if publish_error.is_some() {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };

    (
        status,
        Json(json!({
            "mode": "slug-targeted",
            "dryRun": dry_run,
            "repository": event.repository,
            "branch": event.branch,
            "sha": event.sha,
            "environment": event.environment,
            "publishedVersion": published_version,
            "publishMonitorRunId": publish_monitor_run_id,
            "publishError": publish_error,
            "processed": processed,
            "failed": failed,
            "deletedSlugs": event.deleted_slugs,
            "snippetFiles": event.snippet_files,
            "durationMs": duration_ms,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewRenderRequest {
    pub markdown: String,
    #[serde(default)]
    pub rules_vr: Option<String>,
}

/// `POST /content/preview/render` — zero-Hugo tutorial preview renderer for QA / SAGE (#3530).
///
/// Authenticated via `CONTENT_API_KEY`. Renders full SAP Horizon `__shell__` HTML in `< 15ms`
/// without spawning Hugo or mounting the 248 MB `hugo/static` scaffold.
pub async fn preview_render_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PreviewRenderRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let started = Instant::now();
    if req.markdown.trim().is_empty() {
        return (
            StatusCode::OK,
            [
                ("content-type", "text/html; charset=utf-8"),
                ("x-render-engine", "tutorials-renderer-rs"),
            ],
            r#"<!doctype html><html><head><title>Preview error</title></head><body><section style="padding:2rem"><h1>Preview error</h1><pre style="white-space:pre-wrap">Markdown payload is empty.</pre></section></body></html>"#.to_owned(),
        )
            .into_response();
    }

    let compose_opts = ComposeOptions {
        slug: "__preview__".to_owned(),
        channel: Channel::Preview,
        repo_name: None,
        branch: None,
        allow_preview_data_urls: true,
    };
    let composed = match compose_tutorial(&req.markdown, req.rules_vr.as_deref(), &compose_opts) {
        Ok(c) => c,
        Err(err) => {
            let escaped = tutorials_renderer::escape_html(&err.to_string());
            return (
                StatusCode::OK,
                [
                    ("content-type", "text/html; charset=utf-8"),
                    ("x-render-engine", "tutorials-renderer-rs"),
                ],
                format!(r#"<!doctype html><html><head><title>Preview parse error</title></head><body><section style="padding:2rem"><h1>Preview parse error</h1><pre style="white-space:pre-wrap">{escaped}</pre></section></body></html>"#),
            )
                .into_response();
        }
    };

    let assets = match state.store.load_reference_tutorial_html().await {
        Ok(Some(ref_html)) => TutorialAssetManifest::from_reference_html(&ref_html),
        _ => TutorialAssetManifest::default(),
    };
    let render_opts = TutorialRenderOptions {
        allow_preview_data_urls: true,
        include_vue_mounts: true,
        mission_slug: None,
        is_preview: true,
        related_tutorials: Vec::new(),
        assets,
    };
    let active_shell = state
        .store
        .load_active_shell()
        .await
        .ok()
        .flatten()
        .map(|(_, s)| s);

    let mut html = if let Some(ref shell) = active_shell {
        render_tutorial_full_doc(&composed, shell, &render_opts).full_html
    } else {
        render_standalone_preview_html(&composed, &render_opts)
    };

    if !html.contains(r#"data-preview="true""#)
        && let Some(pos) = html.find("<html")
        && let Some(end) = html[pos..].find('>')
    {
        html.insert_str(pos + end, r#" data-preview="true""#);
    }
    if let Some(ref vr) = req.rules_vr
        && !vr.trim().is_empty()
    {
        let script_tag = render_rules_vr_script_tag(vr);
        if let Some(pos) = html.rfind("</body>") {
            html.insert_str(pos, &script_tag);
        } else {
            html.push_str(&script_tag);
        }
    }

    let ms = started.elapsed().as_millis().to_string();
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        "x-render-engine",
        axum::http::HeaderValue::from_static("tutorials-renderer-rs"),
    );
    if let Ok(hv) = axum::http::HeaderValue::from_str(&ms) {
        resp.headers_mut().insert("x-render-ms", hv);
    }
    resp
}

fn verify_slug_catalog_ownership(
    repository: &str,
    branch: &str,
    environment: &str,
    slugs: &[String],
    catalog: &HashMap<String, tutorials_publish_db::RepoCatalogEntry>,
) -> Result<(), String> {
    if catalog.is_empty() {
        return Ok(());
    }
    let Some((ev_owner, ev_repo)) = repository.trim().split_once('/') else {
        return Err(format!("Invalid repository '{repository}'"));
    };
    let cmp_ev_repo = if environment == "qa" {
        strip_contribution_suffix(ev_repo)
    } else {
        ev_repo.trim()
    };

    for slug in slugs {
        let key = slug.trim().to_ascii_lowercase();
        let Some(cat) = catalog.get(&key) else {
            continue;
        };
        let cat_owner = cat
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(ALLOWED_GITHUB_OWNER);
        let cat_repo = if let Some((_, bare)) = cat.repo.trim().split_once('/') {
            bare
        } else {
            cat.repo.trim()
        };
        if !ev_owner.eq_ignore_ascii_case(cat_owner) || !cmp_ev_repo.eq_ignore_ascii_case(cat_repo)
        {
            return Err(format!(
                "Repository '{repository}' is not authorized to update slug '{slug}' (owned by '{cat_owner}/{cat_repo}')"
            ));
        }
        if environment == "prod"
            && let Some(cat_branch) = cat
                .branch
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && branch != cat_branch
        {
            return Err(format!(
                "Branch '{branch}' does not match catalog default branch '{cat_branch}' for slug '{slug}'"
            ));
        }
    }
    Ok(())
}

fn seo_origin() -> String {
    std::env::var("PUBLIC_PORTAL_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://developers.sap.com".to_owned())
}

/// `GET /content/feeds/sitemap.xml` — direct-from-HANA `< 200ms` sitemap generator (#3530).
pub async fn feed_sitemap_xml_handler(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let rows = match state.store.load_seo_feed_rows().await {
        Ok(r) => r,
        Err(err) => return db_error_response(err),
    };
    let mut entries = vec![
        SitemapEntry {
            path: "/".into(),
            kind: SitemapKind::Homepage,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/tutorials/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/missions/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/concepts/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/topics/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/channels/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
    ];
    for t in rows.tutorials {
        entries.push(SitemapEntry {
            path: format!("/tutorials/{}/", t.slug),
            kind: SitemapKind::Tutorial,
            lastmod: t.lastmod,
            is_private: false,
        });
    }
    for m in rows.missions {
        entries.push(SitemapEntry {
            path: format!("/tutorials/{}/", m.slug),
            kind: SitemapKind::Mission,
            lastmod: m.lastmod,
            is_private: false,
        });
    }
    for g in rows.groups {
        entries.push(SitemapEntry {
            path: format!("/tutorials/{}/", g.slug),
            kind: SitemapKind::Group,
            lastmod: g.lastmod,
            is_private: false,
        });
    }
    for c in rows.concepts {
        entries.push(SitemapEntry {
            path: format!("/concepts/{}/", c.slug),
            kind: SitemapKind::Other,
            lastmod: c.lastmod,
            is_private: false,
        });
    }
    for ch in rows.channels {
        entries.push(SitemapEntry {
            path: format!("/channels/{}/", ch.slug),
            kind: SitemapKind::Other,
            lastmod: ch.lastmod,
            is_private: false,
        });
    }

    let xml = generate_sitemap_xml(&seo_origin(), &entries);
    let ms = started.elapsed().as_millis().to_string();
    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    if let Ok(hv) = axum::http::HeaderValue::from_str(&ms) {
        resp.headers_mut().insert("x-generation-ms", hv);
    }
    resp
}

/// `GET /content/feeds/llms.txt` — direct-from-HANA `< 200ms` LLM index (#3530).
pub async fn feed_llms_txt_handler(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let rows = match state.store.load_seo_feed_rows().await {
        Ok(r) => r,
        Err(err) => return db_error_response(err),
    };
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for t in &rows.tutorials {
        let key = t.primary_tag.trim();
        if !key.is_empty() {
            *counts.entry(key.to_owned()).or_insert(0) += 1;
        }
    }
    let mut categories: Vec<LlmsCategoryCount> = counts
        .into_iter()
        .map(|(tag, count)| {
            let label = tag.split('>').next_back().unwrap_or(&tag).replace('-', " ");
            let slug = tutorials_publish_db::slugify_topic(&tag);
            LlmsCategoryCount { slug, label, count }
        })
        .collect();
    categories.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.slug.cmp(&b.slug)));
    categories.truncate(40);

    let txt = generate_llms_txt(&LlmsIndexInput {
        origin: seo_origin(),
        categories,
    });
    let ms = started.elapsed().as_millis().to_string();
    let mut resp = (StatusCode::OK, txt).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(hv) = axum::http::HeaderValue::from_str(&ms) {
        resp.headers_mut().insert("x-generation-ms", hv);
    }
    resp
}

/// `GET /content/feeds/llms-full.txt` — direct-from-HANA `< 200ms` full LLM tutorial catalog (#3530).
pub async fn feed_llms_full_txt_handler(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let rows = match state.store.load_seo_feed_rows().await {
        Ok(r) => r,
        Err(err) => return db_error_response(err),
    };
    let entries: Vec<LlmsTutorialEntry> = rows
        .tutorials
        .into_iter()
        .map(|t| {
            let tags = if t.primary_tag.is_empty() {
                Vec::new()
            } else {
                vec![t.primary_tag]
            };
            LlmsTutorialEntry {
                slug: t.slug,
                title: t.title,
                level: t.level,
                time_minutes: t.time_minutes,
                tags,
                description: t.description,
                author: t.author,
                lastmod_date: t.lastmod,
                is_private: false,
            }
        })
        .collect();
    let txt = generate_llms_full_txt(&seo_origin(), &entries);
    let ms = started.elapsed().as_millis().to_string();
    let mut resp = (StatusCode::OK, txt).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(hv) = axum::http::HeaderValue::from_str(&ms) {
        resp.headers_mut().insert("x-generation-ms", hv);
    }
    resp
}

fn gzip_bytes(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw)?;
    enc.finish()
}
