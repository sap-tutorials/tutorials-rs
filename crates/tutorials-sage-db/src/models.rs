//! Wire models for `tutorials-sage-db` matching the `AuthorSageService` CDS & Express contracts.

use serde::{Deserialize, Serialize};

/// Owned tutorial row returned by `GET /author/MyOwnedTutorials` (priority 1, 3, 4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyOwnedTutorialRow {
    #[serde(rename = "ID")]
    pub id: String,
    pub slug: String,
    pub title: String,
    pub status: Option<String>,
    pub primary_tag: Option<String>,
    pub repository_name: Option<String>,
    pub reviewed_date: Option<String>,
    pub notification_date: Option<String>,
    pub notification_number: i32,
    pub best_priority: i32,
}

/// Read-only taxonomy tag entry returned by `GET /author/Tags`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TagRow {
    #[serde(rename = "ID")]
    pub id: String,
    pub name: Option<String>,
    pub label: Option<String>,
    pub title_path: Option<String>,
    pub semaphore_id: Option<String>,
}

/// Result of `POST /author/reviewTutorial`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewTutorialResult {
    pub reviewed_date: String,
    pub notification_number: i32,
}

/// Result of `POST /author/snoozeTutorial`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnoozeTutorialResult {
    pub notification_date: String,
    pub notification_number: i32,
}

/// Summary DTO for a content publish run in `ContentPublishRuns`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorRunDto {
    #[serde(rename = "ID")]
    pub id: String,
    pub github_run_id: Option<String>,
    pub channel: String,
    pub status: String,
    pub phase: Option<String>,
    pub progress_pct: i32,
    pub trigger_source: Option<String>,
    pub slug: Option<String>,
    #[serde(default)]
    pub slugs: Vec<String>,
    pub preview_url: Option<String>,
    pub initiated_by: Option<String>,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub error_summary: Option<String>,
}

/// Structured phase/error log entry from `ContentPublishRunLogs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorLogEntry {
    #[serde(rename = "ID")]
    pub id: String,
    pub seq: i32,
    pub timestamp: Option<String>,
    pub phase: Option<String>,
    pub level: String,
    pub slug: Option<String>,
    pub message: String,
    pub details: Option<String>,
}

/// Response returned by `getPublishMonitorRuns`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorRunsResponse {
    #[serde(default)]
    pub runs: Vec<PublishMonitorRunDto>,
    pub total_matched: usize,
    pub active_count: usize,
    pub my_active_count: usize,
    #[serde(rename = "succeeded24h")]
    pub succeeded_24h: usize,
    #[serde(rename = "failed24h")]
    pub failed_24h: usize,
    pub poll_interval_ms: u64,
    pub server_time: String,
}

/// Full run detail with ordered log entries returned by `getPublishMonitorRunDetail`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorRunDetail {
    #[serde(flatten)]
    pub run: PublishMonitorRunDto,
    #[serde(default)]
    pub logs: Vec<PublishMonitorLogEntry>,
}

/// Filter parameters for [`crate::SageStore::get_publish_monitor_runs`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishMonitorQuery {
    pub scope: String,
    pub channel: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
    pub slug: Option<String>,
    pub limit: usize,
}

/// Single release changelog item inside [`SageVersionResponse::changes_since`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SageReleaseChange {
    pub version: String,
    pub title: String,
    pub is_required: bool,
    pub release_notes: String,
    pub release_notes_html: String,
    pub published_at: Option<String>,
}

/// Response payload for `GET /api/sage/version` (Issue #3448).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SageVersionResponse {
    pub has_release: bool,
    pub latest_version: Option<String>,
    pub title: Option<String>,
    pub release_notes: String,
    pub release_notes_html: String,
    pub published_at: Option<String>,
    pub is_required: bool,
    pub min_required_version: Option<String>,
    pub filename: Option<String>,
    pub byte_size: Option<u64>,
    pub content_hash: Option<String>,
    pub download_url: Option<String>,
    pub web_download_url: String,
    pub current_version: Option<String>,
    pub update_available: Option<bool>,
    pub update_required: Option<bool>,
    pub update_level: Option<String>,
    #[serde(default)]
    pub changes_since: Vec<SageReleaseChange>,
}

/// Downloadable `.vsix` release binary returned by [`crate::SageStore::load_sage_release_asset`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SageReleaseAsset {
    pub version: String,
    pub filename: String,
    pub content_hash: Option<String>,
    pub byte_size: Option<u64>,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Response returned by `POST /author/saveRulesVrAnswers`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveRulesVrResponse {
    pub sanitized_content: String,
    pub saved_validation_rules: usize,
    pub saved_ai_specs: usize,
    pub had_cleartext_answers: bool,
}
