//! Request, response, configuration, and telemetry models for content publish sessions.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default public CDS namespace (`com.sap.developers.ims`).
pub const DEFAULT_NAMESPACE: &str = "com.sap.developers.ims";

/// Default advisory lock TTL in seconds (30 minutes, matching `content-publish-session.js`).
pub const DEFAULT_LOCK_TTL_SECS: i64 = 1800;

/// Runtime configuration controlling namespace targeting, Option B delta flags, and lock TTL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishConfig {
    /// CDS namespace (e.g. `"com.sap.developers.ims"` or `"com.sap.developers.ims.qa"`).
    pub namespace: String,
    /// Option B dual-write flag: mirror freshly written slugs into `ContentCurrent` and `ContentHistory`.
    #[serde(default)]
    pub delta_write: bool,
    /// Option B read flag: read `__shell__` and prior hashes from `ContentCurrent` before falling back.
    #[serde(default)]
    pub delta_read: bool,
    /// Option B steady-state flag: skip O(corpus) carry-forward into `ContentFiles(newVersion)`.
    #[serde(default)]
    pub delta_skip_carry_forward: bool,
    /// Advisory `JobLocks` lease duration in seconds (default: `1800`).
    pub lock_ttl_secs: i64,
}

impl Default for PublishConfig {
    fn default() -> Self {
        Self {
            namespace: DEFAULT_NAMESPACE.to_owned(),
            delta_write: false,
            delta_read: false,
            delta_skip_carry_forward: false,
            lock_ttl_secs: DEFAULT_LOCK_TTL_SECS,
        }
    }
}

impl PublishConfig {
    /// Returns `true` when targeting the public production/DEV namespace (`com.sap.developers.ims`).
    ///
    /// Guards public-only invariants such as blocking `-Contribution` repos and recomputing
    /// `TaskRecords` progress.
    #[must_use]
    pub fn is_public_namespace(&self) -> bool {
        self.namespace == DEFAULT_NAMESPACE
    }

    /// Return the uppercase HANA table prefix derived from `namespace`.
    #[must_use]
    pub fn table_prefix(&self) -> String {
        crate::sql::table_prefix(&self.namespace)
    }
}

/// Parameters to start a new chunked content publish session (`POST /content/publish/begin`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginSessionInput {
    pub trigger: String,
    #[serde(default)]
    pub hugo_version: Option<String>,
    #[serde(default)]
    pub expected_slug_count: usize,
    pub initiator: String,
}

/// Result returned when a publish session is opened.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginSessionOutput {
    pub session_id: String,
    pub version: i32,
    pub expected_slug_count: usize,
    pub expires_at: String,
}

/// Single gzipped HTML (and optional gzipped source markdown) file appended to a publish session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub slug: String,
    pub gzipped_html: Vec<u8>,
    #[serde(default)]
    pub gzipped_source: Option<Vec<u8>>,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub source_repo: Option<String>,
    #[serde(default)]
    pub body_hash: Option<String>,
}

/// Parsed tutorial step metadata persisted into `Steps`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepMetadata {
    pub step_number: i32,
    pub title: String,
    #[serde(default)]
    pub duration: Option<i32>,
    #[serde(default)]
    pub validation_type: Option<String>,
}

/// Parsed tutorial metadata persisted into `Tutorials`, `Steps`, `TutorialMeta`, and `TutorialVariables`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialMetadataInput {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub experience_tag: Option<String>,
    #[serde(default)]
    pub primary_tag: Option<String>,
    #[serde(default)]
    pub time_to_complete: Option<i32>,
    #[serde(default)]
    pub step_count: Option<i32>,
    #[serde(default)]
    pub optional_steps: Option<String>,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub author_name: Option<String>,
    #[serde(default)]
    pub author_profile: Option<String>,
    #[serde(default)]
    pub author_email: Option<String>,
    #[serde(default)]
    pub contributors: Vec<String>,
    #[serde(default)]
    pub steps: Vec<StepMetadata>,
    #[serde(default)]
    pub variables: Option<serde_json::Value>,
}

/// Batch payload appended to an open publish session (`POST /content/publish/append`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppendBatchInput {
    pub session_id: String,
    #[serde(default)]
    pub files: Vec<FileEntry>,
    #[serde(default)]
    pub metadata: Vec<TutorialMetadataInput>,
    #[serde(default)]
    pub body_texts: HashMap<String, String>,
    #[serde(default)]
    pub branch_specs: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub is_server_render: bool,
}

/// Summary returned after appending a batch to an open publish session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppendBatchOutput {
    pub slugs_accepted: usize,
    pub written_slugs: Vec<String>,
    pub blocked_contribution_slugs: Vec<String>,
    pub total_size_bytes: u64,
    pub batch_hash: String,
}

/// Input to finalize and activate an open publish session (`POST /content/publish/commit`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitSessionInput {
    pub session_id: String,
    #[serde(default)]
    pub allow_revert_slugs: Vec<String>,
    #[serde(default)]
    pub pipeline_token: Option<String>,
    #[serde(default)]
    pub concept_phase_token: Option<String>,
}

/// Audit record for a slug whose incoming `sourceHash` matched an abandoned prior version (#672).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertRecord {
    pub slug: String,
    pub previous_source_hash: String,
    pub new_source_hash: String,
}

/// Summary returned after committing a publish session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitSessionOutput {
    pub version: i32,
    pub file_count: usize,
    pub total_size_bytes: u64,
    pub duration_ms: u64,
    pub carried_forward: usize,
    pub fresh_slugs: Vec<String>,
    pub rejected_reverts: Vec<RevertRecord>,
    pub allowed_reverts: Vec<String>,
    pub already_active: bool,
}

/// Phase-skip tokens read from the currently-ACTIVE manifest and its published `__shell__`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PriorManifestTokens {
    pub active_version: Option<i32>,
    pub pipeline_token: Option<String>,
    pub concept_phase_token: Option<String>,
    pub prior_shell_hash: Option<String>,
}

/// Structured per-phase timing metric for publish observability.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishTimingPhase {
    pub phase: String,
    pub duration_ms: u64,
    pub rows_written: usize,
}

/// Structured log entry persisted into `ContentPublishRunLogs` (#3447).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorLogEntry {
    pub phase: String,
    /// `INFO`, `WARN`, or `ERROR`.
    pub level: String,
    #[serde(default)]
    pub slug: Option<String>,
    pub message: String,
    #[serde(default)]
    pub details: Option<String>,
}

/// Input to upsert a live `ContentPublishRuns` record + append `ContentPublishRunLogs`
/// so Admin-UI Content Publish Monitor and SAGE reflect server-side webhook rebuilds (#3447 / #3529).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorRunInput {
    pub github_run_id: String,
    #[serde(default)]
    pub github_run_number: Option<i32>,
    #[serde(default)]
    pub github_run_url: Option<String>,
    pub workflow_name: String,
    /// `qa`, `dev`, or `prod`.
    pub channel: String,
    /// e.g. `slug-targeted`.
    pub mode: String,
    /// e.g. `push` or `repository_dispatch`.
    pub trigger_event: String,
    /// e.g. `rust-webhook`.
    pub trigger_source: String,
    /// `QUEUED`, `RUNNING`, `SUCCESS`, `PARTIAL`, `FAILED`, or `CANCELLED`.
    pub status: String,
    pub progress_pct: i32,
    pub current_phase: String,
    pub phase_label: String,
    #[serde(default)]
    pub slugs: Vec<String>,
    pub published_count: i32,
    pub error_count: i32,
    #[serde(default)]
    pub source_repo: Option<String>,
    #[serde(default)]
    pub source_ref: Option<String>,
    #[serde(default)]
    pub pr_number: Option<i32>,
    #[serde(default)]
    pub pr_url: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    pub initiator: String,
    #[serde(default)]
    pub manifest_version: Option<i32>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub error_summary: Option<String>,
    pub duration_ms: i32,
    #[serde(default)]
    pub logs: Vec<PublishMonitorLogEntry>,
}

/// Build the canonical `previewUrls` JSON array matching `packages/core/publish-monitor.js`.
#[must_use]
pub fn build_preview_urls_json(slugs: &[String], channel: &str) -> String {
    let ch = match channel.trim().to_ascii_lowercase().as_str() {
        "qa" => "qa",
        "dev" => "dev",
        _ => "prod",
    };
    let prod_origin = std::env::var("PUBLIC_PORTAL_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://developers.sap.com".to_owned());
    let prod_origin = prod_origin.trim_end_matches('/');
    let dev_origin = std::env::var("APPROUTER_DEV_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "https://tutorial-system-dev-tutorials-approuter.cfapps.eu10-005.hana.ondemand.com"
                .to_owned()
        });
    let dev_origin = dev_origin.trim_end_matches('/');

    let entries: Vec<serde_json::Value> = slugs
        .iter()
        .take(25)
        .map(|raw_slug| {
            let slug = raw_slug.trim().to_ascii_lowercase();
            let url = match ch {
                "qa" => format!("{prod_origin}/tutorials-qa/{slug}"),
                "dev" => format!("{dev_origin}/tutorials/{slug}"),
                _ => format!("{prod_origin}/tutorials/{slug}"),
            };
            serde_json::json!({
                "slug": slug,
                "url": url,
                "channel": ch,
            })
        })
        .collect();
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_owned())
}

/// Lightweight tutorial row loaded from HANA for `< 200ms` direct `sitemap.xml` / `llms*.txt` generation (#3530).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeoTutorialRow {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub level: String,
    pub time_minutes: i32,
    pub primary_tag: String,
    pub author: String,
    pub lastmod: Option<String>,
}

/// Lightweight `(slug, lastmod)` row for Missions, Groups, Concepts, and Channels in `sitemap.xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeoSlugRow {
    pub slug: String,
    pub lastmod: Option<String>,
}

/// Direct-from-HANA snapshot powering `< 200ms` `sitemap.xml`, `llms.txt`, and `llms-full.txt` (#3530).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeoFeedRows {
    pub tutorials: Vec<SeoTutorialRow>,
    pub missions: Vec<SeoSlugRow>,
    pub groups: Vec<SeoSlugRow>,
    pub concepts: Vec<SeoSlugRow>,
    pub channels: Vec<SeoSlugRow>,
}

/// Repository ownership record from `RepoCatalog` used to authorize webhook slug updates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoCatalogEntry {
    pub slug: String,
    pub owner: Option<String>,
    pub repo: String,
    pub branch: Option<String>,
}

/// Returns `true` when `repo` ends with `-Contribution` (case-insensitive).
#[must_use]
pub fn is_contribution_repo(repo: &str) -> bool {
    repo.trim().to_ascii_lowercase().ends_with("-contribution")
}
