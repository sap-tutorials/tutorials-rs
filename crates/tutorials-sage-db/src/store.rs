//! [`SageStore`] async persistence trait and shared pure-Rust domain helpers
//! (SemVer 2.0.0 release policy, publish monitor filtering/KPIs, safe Markdown rendering,
//! and `StagedRulesVrAnswers` JSON payload codecs).

use crate::error::SageDbError;
use crate::models::{
    MyOwnedTutorialRow, PublishMonitorQuery, PublishMonitorRunDetail, PublishMonitorRunDto,
    PublishMonitorRunsResponse, ReviewTutorialResult, SageReleaseAsset, SageReleaseChange,
    SageVersionResponse, SaveRulesVrResponse, SnoozeTutorialResult, TagRow,
};
use crate::policy::ResolvedAuthor;
use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use tutorials_naming::{NamingEntry, NamingRule};
use tutorials_rules_vr::{
    ArtifactKind, HydrateResult, McqOption, STORED_SENTINEL, SanitizeAndStageResult,
    StoredCodeCheck, StoredRulesSnapshot, StoredValidationRule,
};

/// Default public web download page advertised by `/api/sage/version`.
pub const DEFAULT_SAGE_WEB_DOWNLOAD_URL: &str = "https://developers.sap.com/api-docs/sage/";

/// Default maximum changelog entries returned in [`SageVersionResponse::changes_since`].
pub const DEFAULT_MAX_CHANGES_SINCE: usize = 20;

/// Adaptive poll interval (ms) while any publish monitor run is active (`QUEUED` / `RUNNING`).
pub const ACTIVE_POLL_INTERVAL_MS: u64 = 3_000;

/// Adaptive poll interval (ms) when no publish monitor runs are active.
pub const IDLE_POLL_INTERVAL_MS: u64 = 30_000;

/// Heartbeat staleness threshold (45 minutes), matching `packages/core/publish-monitor.js`.
pub const STALE_HEARTBEAT_SECS: i64 = 45 * 60;

/// Maximum log entries returned by [`SageStore::get_publish_monitor_run_detail`].
pub const MAX_DETAIL_LOGS: usize = 500;

/// Default and maximum run list limits for [`SageStore::get_publish_monitor_runs`].
pub const DEFAULT_LIST_LIMIT: usize = 50;
pub const MAX_LIST_LIMIT: usize = 100;

static RE_SEMVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")
        .expect("valid SemVer 2.0.0 regex")
});

/// Async database abstraction implemented by [`crate::HanaSageStore`] and [`crate::InMemorySageStore`].
#[async_trait]
pub trait SageStore: Send + Sync {
    /// Verify connectivity to the backing store (`SELECT 1 FROM DUMMY` on HANA).
    async fn health_check(&self) -> Result<(), SageDbError>;

    /// Resolve an authenticated author principal to a non-anonymized `Users` row.
    ///
    /// Lookup order:
    /// 1. Check `PrincipalErasureDecisions` when `fingerprint` is provided (fail closed -> 403).
    /// 2. `(issuer, subject)` link in `UserIdentities`.
    /// 3. Canonical `sap_id` in `Users` (`ANONYMIZEDAT IS NULL`).
    async fn resolve_author_user(
        &self,
        issuer: &str,
        subject: &str,
        sap_id: &str,
        email: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<Option<ResolvedAuthor>, SageDbError>;

    /// List active/draft tutorials owned by `user_id` (`bestPriority IN (1, 3, 4)`).
    async fn get_my_owned_tutorials(
        &self,
        user_id: &str,
    ) -> Result<Vec<MyOwnedTutorialRow>, SageDbError>;

    /// List read-only taxonomy tags (optionally capped to `top`).
    async fn list_tags(
        &self,
        top: Option<usize>,
        skip: Option<usize>,
    ) -> Result<Vec<TagRow>, SageDbError>;

    /// Case-insensitive slug availability check against `Tutorials` (`true` = available).
    async fn is_slug_available(&self, slug: &str) -> Result<bool, SageDbError>;

    /// Mark an owned tutorial as reviewed (`reviewedDate = now`, `notificationNumber = 0`,
    /// clears `firstNotificationDate` & `lastNotificationDate`).
    async fn review_tutorial(
        &self,
        user_id: &str,
        tutorial_id: &str,
    ) -> Result<ReviewTutorialResult, SageDbError>;

    /// Snooze review notifications for an owned tutorial by `days` (`1..=365`).
    async fn snooze_tutorial(
        &self,
        user_id: &str,
        tutorial_id: &str,
        days: i32,
    ) -> Result<SnoozeTutorialResult, SageDbError>;

    /// Load the full SAP Naming Center rules and catalog entries for SAGE linting & lookup.
    async fn load_naming_corpus(&self) -> Result<(Vec<NamingRule>, Vec<NamingEntry>), SageDbError>;

    /// Hydrate `@stored-in-ims` sentinels (or synthesize `rules.vr` when `rules_vr_content` is
    /// absent/empty) for an owned tutorial, overlaying `StagedRulesVrAnswers` over live rows.
    async fn hydrate_rules_vr(
        &self,
        user_id: &str,
        slug: &str,
        rules_vr_content: Option<&str>,
    ) -> Result<HydrateResult, SageDbError>;

    /// Sanitize cleartext answers out of `rules.vr`, verify `@stored-in-ims` SHA-256 question
    /// fingerprints, and atomically replace staged rows in `StagedRulesVrAnswers`.
    async fn save_rules_vr_answers(
        &self,
        user_id: &str,
        slug: &str,
        rules_vr_content: &str,
    ) -> Result<SaveRulesVrResponse, SageDbError>;

    /// List recent content publish runs with "My Jobs" matching, filtering, and 24h KPI counts.
    async fn get_publish_monitor_runs(
        &self,
        user_id: &str,
        sap_id: &str,
        query: PublishMonitorQuery,
    ) -> Result<PublishMonitorRunsResponse, SageDbError>;

    /// Return full detail and up to 500 ordered log entries for a run (by DB UUID or GitHub run ID).
    async fn get_publish_monitor_run_detail(
        &self,
        run_id: &str,
    ) -> Result<PublishMonitorRunDetail, SageDbError>;

    /// Return the highest semver among downloadable (`hasAsset = true`) required SAGE releases.
    async fn get_min_required_sage_version(&self) -> Result<Option<String>, SageDbError>;

    /// Evaluate the SAGE release catalog for `GET /api/sage/version`.
    async fn get_sage_version_info(
        &self,
        current_version: Option<&str>,
    ) -> Result<SageVersionResponse, SageDbError>;

    /// Load the `.vsix` binary for `"latest"` or an explicit semantic version (`404` if missing).
    async fn load_sage_release_asset(&self, version: &str)
    -> Result<SageReleaseAsset, SageDbError>;

    /// Load the active `__shell__` HTML chrome from HANA (`ContentCurrent` → active `ContentFiles`)
    /// so `POST /preview/render` splices tutorial markup into full SAP Horizon styling zero-Hugo.
    async fn load_active_shell_html(&self) -> Result<Option<String>, SageDbError> {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Shared SAGE Release Record & SemVer 2.0.0 Policy Engine
// ---------------------------------------------------------------------------

/// Persistence-neutral representation of a `SageReleases` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SageReleaseRecord {
    pub version: String,
    pub title: Option<String>,
    pub release_notes: String,
    pub is_latest: bool,
    pub is_required: bool,
    pub published_at: Option<String>,
    pub filename: Option<String>,
    pub mime_type: Option<String>,
    pub byte_size: Option<u64>,
    pub content_hash: Option<String>,
    pub source_url: Option<String>,
    pub has_asset: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<String>,
}

/// Normalize a SAGE version string (e.g. `"v2.2.0"` -> `Some("2.2.0")`), returning `None` if invalid.
#[must_use]
pub fn try_normalize_sage_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let cleaned = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if cleaned.is_empty() || !RE_SEMVER.is_match(cleaned) {
        return None;
    }
    Some(cleaned.to_owned())
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let norm = try_normalize_sage_version(raw)?;
    let caps = RE_SEMVER.captures(&norm)?;
    let major = caps.get(1)?.as_str().parse::<u64>().ok()?;
    let minor = caps.get(2)?.as_str().parse::<u64>().ok()?;
    let patch = caps.get(3)?.as_str().parse::<u64>().ok()?;
    let prerelease = caps
        .get(4)
        .map(|m| m.as_str().split('.').map(ToOwned::to_owned).collect())
        .unwrap_or_default();
    Some(ParsedSemver {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// SemVer 2.0.0 comparator (exact parity with `packages/core/sage-version.js#compareSemver`).
#[must_use]
pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    let pa = parse_semver(a)?;
    let pb = parse_semver(b)?;

    let core = (pa.major, pa.minor, pa.patch).cmp(&(pb.major, pb.minor, pb.patch));
    if core != Ordering::Equal {
        return Some(core);
    }

    match (pa.prerelease.is_empty(), pb.prerelease.is_empty()) {
        (true, true) => return Some(Ordering::Equal),
        (true, false) => return Some(Ordering::Greater),
        (false, true) => return Some(Ordering::Less),
        (false, false) => {}
    }

    let len = pa.prerelease.len().max(pb.prerelease.len());
    for i in 0..len {
        let Some(ai) = pa.prerelease.get(i) else {
            return Some(Ordering::Less);
        };
        let Some(bi) = pb.prerelease.get(i) else {
            return Some(Ordering::Greater);
        };
        if ai == bi {
            continue;
        }
        let a_num = ai.chars().all(|c| c.is_ascii_digit());
        let b_num = bi.chars().all(|c| c.is_ascii_digit());
        match (a_num, b_num) {
            (true, true) => {
                let ord = ai.parse::<u128>().ok().cmp(&bi.parse::<u128>().ok());
                if ord != Ordering::Equal {
                    return Some(ord);
                }
            }
            (true, false) => return Some(Ordering::Less),
            (false, true) => return Some(Ordering::Greater),
            (false, false) => return Some(ai.cmp(bi)),
        }
    }

    Some(Ordering::Equal)
}

/// Sort downloadable (`has_asset == true`) release rows descending by SemVer 2.0.0,
/// tie-breaking by `published_at` descending.
#[must_use]
pub fn sort_published_sage_releases(rows: &[SageReleaseRecord]) -> Vec<SageReleaseRecord> {
    let mut published: Vec<SageReleaseRecord> = rows
        .iter()
        .filter_map(|r| {
            if !r.has_asset {
                return None;
            }
            let norm = try_normalize_sage_version(&r.version)?;
            let mut copy = r.clone();
            copy.version = norm;
            Some(copy)
        })
        .collect();

    published.sort_by(|a, b| {
        let sem_ord = compare_semver(&b.version, &a.version).unwrap_or(Ordering::Equal);
        if sem_ord != Ordering::Equal {
            return sem_ord;
        }
        let da = a
            .published_at
            .as_deref()
            .and_then(parse_timestamp_utc)
            .map(|d| d.timestamp_millis())
            .unwrap_or(0);
        let db = b
            .published_at
            .as_deref()
            .and_then(parse_timestamp_utc)
            .map(|d| d.timestamp_millis())
            .unwrap_or(0);
        db.cmp(&da)
    });

    published
}

/// Select the effective latest downloadable release, enforcing the invariant that the advertised
/// latest release is never below `min_required_version`.
#[must_use]
pub fn select_effective_latest_release(rows: &[SageReleaseRecord]) -> Option<SageReleaseRecord> {
    let sorted = sort_published_sage_releases(rows);
    if sorted.is_empty() {
        return None;
    }
    let highest_required = sorted.iter().find(|r| r.is_required);
    let marked_latest = sorted.iter().find(|r| r.is_latest).unwrap_or(&sorted[0]);

    let latest = match highest_required {
        Some(req)
            if compare_semver(&marked_latest.version, &req.version) == Some(Ordering::Less) =>
        {
            req
        }
        _ => marked_latest,
    };
    Some(latest.clone())
}

/// Compute `minRequiredVersion`: highest semver among downloadable releases with `is_required == true`.
#[must_use]
pub fn compute_min_required_sage_version(rows: &[SageReleaseRecord]) -> Option<String> {
    let sorted = sort_published_sage_releases(rows);
    sorted
        .into_iter()
        .find(|r| r.is_required)
        .map(|r| r.version)
}

/// Evaluate SAGE version metadata for `GET /api/sage/version`.
///
/// Exact parity with `packages/core/sage-version.js#evaluateSageVersion`.
#[must_use]
pub fn evaluate_sage_version(
    rows: &[SageReleaseRecord],
    current_version_raw: Option<&str>,
) -> SageVersionResponse {
    let current_version = current_version_raw.and_then(try_normalize_sage_version);
    let sorted = sort_published_sage_releases(rows);

    if sorted.is_empty() {
        return SageVersionResponse {
            has_release: false,
            latest_version: None,
            title: None,
            release_notes: String::new(),
            release_notes_html: String::new(),
            published_at: None,
            is_required: false,
            min_required_version: None,
            filename: None,
            byte_size: None,
            content_hash: None,
            download_url: None,
            web_download_url: DEFAULT_SAGE_WEB_DOWNLOAD_URL.to_owned(),
            current_version,
            update_available: Some(false),
            update_required: Some(false),
            update_level: Some("none".to_owned()),
            changes_since: Vec::new(),
        };
    }

    let highest_required = sorted.iter().find(|r| r.is_required);
    let min_required_version = highest_required.map(|r| r.version.clone());
    let marked_latest = sorted.iter().find(|r| r.is_latest).unwrap_or(&sorted[0]);
    let latest = match highest_required {
        Some(req)
            if compare_semver(&marked_latest.version, &req.version) == Some(Ordering::Less) =>
        {
            req
        }
        _ => marked_latest,
    };

    let mut update_available: Option<bool> = None;
    let mut update_required: Option<bool> = None;
    let mut update_level: Option<String> = None;
    let mut changes_since: Vec<SageReleaseChange> = Vec::new();

    if let Some(ref cur) = current_version {
        let behind_latest = compare_semver(cur, &latest.version) == Some(Ordering::Less);
        let behind_min_required = min_required_version
            .as_deref()
            .is_some_and(|min_v| compare_semver(cur, min_v) == Some(Ordering::Less));

        let req = behind_min_required;
        let avail = behind_latest || behind_min_required;
        update_required = Some(req);
        update_available = Some(avail);
        update_level = Some(
            if req {
                "required"
            } else if avail {
                "recommended"
            } else {
                "none"
            }
            .to_owned(),
        );

        if avail {
            changes_since = sorted
                .iter()
                .filter(|r| {
                    compare_semver(&r.version, cur) == Some(Ordering::Greater)
                        && compare_semver(&r.version, &latest.version)
                            .is_some_and(|o| o != Ordering::Greater)
                })
                .take(DEFAULT_MAX_CHANGES_SINCE)
                .map(|r| SageReleaseChange {
                    version: r.version.clone(),
                    title: r
                        .title
                        .as_deref()
                        .filter(|t| !t.trim().is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("SAGE {}", r.version)),
                    is_required: r.is_required,
                    release_notes: r.release_notes.clone(),
                    release_notes_html: render_safe_markdown(&r.release_notes),
                    published_at: r.published_at.clone(),
                })
                .collect();
        }
    }

    let filename = latest
        .filename
        .as_deref()
        .filter(|f| !f.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("sage-tutorial-extension-{}.vsix", latest.version));

    let encoded_version = latest.version.replace('+', "%2B");
    let title = latest
        .title
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("SAGE {}", latest.version));

    SageVersionResponse {
        has_release: true,
        latest_version: Some(latest.version.clone()),
        title: Some(title),
        release_notes: latest.release_notes.clone(),
        release_notes_html: render_safe_markdown(&latest.release_notes),
        published_at: latest.published_at.clone(),
        is_required: latest.is_required,
        min_required_version,
        filename: Some(filename),
        byte_size: latest.byte_size,
        content_hash: latest.content_hash.clone().filter(|h| !h.is_empty()),
        download_url: Some(format!("/api/sage/releases/{encoded_version}/download")),
        web_download_url: DEFAULT_SAGE_WEB_DOWNLOAD_URL.to_owned(),
        current_version,
        update_available,
        update_required,
        update_level,
        changes_since,
    }
}

/// Safe Markdown-to-HTML renderer for release notes (`html: false` — escapes raw HTML).
#[must_use]
pub fn render_safe_markdown(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    let mut in_list = false;
    let mut para_lines: Vec<String> = Vec::new();

    let flush_para = |out: &mut String, para_lines: &mut Vec<String>| {
        if !para_lines.is_empty() {
            out.push_str("<p>");
            out.push_str(&para_lines.join("<br>\n"));
            out.push_str("</p>\n");
            para_lines.clear();
        }
    };

    for raw_line in trimmed.replace("\r\n", "\n").lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_para(&mut out, &mut para_lines);
            if in_list {
                out.push_str("</ul>\n");
                in_list = false;
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("### ") {
            flush_para(&mut out, &mut para_lines);
            if in_list {
                out.push_str("</ul>\n");
                in_list = false;
            }
            out.push_str("<h3>");
            out.push_str(&render_inline_markdown(rest));
            out.push_str("</h3>\n");
        } else if let Some(rest) = line.strip_prefix("## ") {
            flush_para(&mut out, &mut para_lines);
            if in_list {
                out.push_str("</ul>\n");
                in_list = false;
            }
            out.push_str("<h2>");
            out.push_str(&render_inline_markdown(rest));
            out.push_str("</h2>\n");
        } else if let Some(rest) = line.strip_prefix("# ") {
            flush_para(&mut out, &mut para_lines);
            if in_list {
                out.push_str("</ul>\n");
                in_list = false;
            }
            out.push_str("<h1>");
            out.push_str(&render_inline_markdown(rest));
            out.push_str("</h1>\n");
        } else if let Some(rest) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            flush_para(&mut out, &mut para_lines);
            if !in_list {
                out.push_str("<ul>\n");
                in_list = true;
            }
            out.push_str("<li>");
            out.push_str(&render_inline_markdown(rest));
            out.push_str("</li>\n");
        } else {
            if in_list {
                out.push_str("</ul>\n");
                in_list = false;
            }
            para_lines.push(render_inline_markdown(line));
        }
    }

    flush_para(&mut out, &mut para_lines);
    if in_list {
        out.push_str("</ul>\n");
    }
    out.trim_end().to_owned()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn render_inline_markdown(s: &str) -> String {
    static RE_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`([^`]+)`").unwrap());
    static RE_BOLD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\*\*([^*]+)\*\*").unwrap());

    let escaped = escape_html(s);
    let with_code = RE_CODE.replace_all(&escaped, "<code>$1</code>");
    RE_BOLD
        .replace_all(&with_code, "<strong>$1</strong>")
        .into_owned()
}

// ---------------------------------------------------------------------------
// Shared Publish Monitor Row & Filtering/KPI Engine
// ---------------------------------------------------------------------------

/// Persistence-neutral representation of a `ContentPublishRuns` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawPublishRunRow {
    pub id: String,
    pub github_run_id: Option<String>,
    pub channel: String,
    pub status: String,
    pub phase: Option<String>,
    pub progress_pct: i32,
    pub trigger_source: Option<String>,
    pub slugs: Vec<String>,
    pub preview_url: Option<String>,
    pub actor: Option<String>,
    pub initiator: Option<String>,
    pub source_repo: Option<String>,
    pub pr_number: Option<i32>,
    pub summary: Option<String>,
    pub error_summary: Option<String>,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub last_heartbeat_at: Option<String>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
}

/// Convert a [`RawPublishRunRow`] into a wire [`PublishMonitorRunDto`].
#[must_use]
pub fn raw_run_to_dto(row: &RawPublishRunRow) -> PublishMonitorRunDto {
    let primary_slug = row.slugs.first().cloned();
    let preview_url = row.preview_url.clone().or_else(|| {
        primary_slug
            .as_deref()
            .map(|s| default_preview_url(s, &row.channel))
    });
    let initiated_by = row
        .initiator
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| row.actor.clone());

    PublishMonitorRunDto {
        id: row.id.clone(),
        github_run_id: row.github_run_id.clone(),
        channel: row.channel.clone(),
        status: row.status.clone(),
        phase: row.phase.clone(),
        progress_pct: row.progress_pct,
        trigger_source: row.trigger_source.clone(),
        slug: primary_slug,
        slugs: row.slugs.clone(),
        preview_url,
        initiated_by,
        started_at: row.started_at.clone(),
        completed_at: row.completed_at.clone(),
        error_summary: row.error_summary.clone(),
    }
}

/// Build the default preview URL for a slug + channel (`qa`, `dev`, or `prod`).
#[must_use]
pub fn default_preview_url(slug: &str, channel: &str) -> String {
    match channel.trim().to_ascii_lowercase().as_str() {
        "qa" => format!("https://developers.sap.com/tutorials-qa/{slug}"),
        "dev" => format!(
            "https://tutorial-system-dev-tutorials-approuter.cfapps.eu10-005.hana.ondemand.com/tutorials/{slug}"
        ),
        _ => format!("https://developers.sap.com/tutorials/{slug}"),
    }
}

/// Returns `true` when `status` is an active publish status (`QUEUED` or `RUNNING`).
#[must_use]
pub fn is_active_publish_status(status: &str) -> bool {
    matches!(status.to_ascii_uppercase().as_str(), "QUEUED" | "RUNNING")
}

/// Returns `true` when an active run has exceeded the 45-minute stale heartbeat threshold.
#[must_use]
pub fn is_publish_run_stale(row: &RawPublishRunRow, now: DateTime<Utc>) -> bool {
    if !is_active_publish_status(&row.status) {
        return false;
    }
    let ref_ts = row
        .last_heartbeat_at
        .as_deref()
        .or(row.modified_at.as_deref())
        .or(row.started_at.as_deref())
        .or(row.created_at.as_deref());
    let Some(dt) = ref_ts.and_then(parse_timestamp_utc) else {
        return false;
    };
    (now - dt).num_seconds() > STALE_HEARTBEAT_SECS
}

/// Exact-token "My Jobs" matcher (parity with `packages/core/publish-monitor.js#isRunMine`).
#[must_use]
pub fn is_publish_run_mine(
    row: &RawPublishRunRow,
    owned_slugs: &HashSet<String>,
    identity_tokens: &HashSet<String>,
) -> bool {
    if !row.slugs.is_empty() && !owned_slugs.is_empty() {
        for s in &row.slugs {
            if owned_slugs.contains(&s.to_ascii_lowercase()) {
                return true;
            }
        }
    }

    if let Some(actor) = row
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && identity_tokens.contains(&actor.to_ascii_lowercase())
    {
        return true;
    }

    if let Some(ts) = row
        .trigger_source
        .as_deref()
        .map(str::trim)
        .filter(|s| s.contains(':'))
    {
        for seg in ts.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            let lc = seg.to_ascii_lowercase();
            if identity_tokens.contains(&lc) {
                return true;
            }
            if let Some((prefix, _)) = lc.split_once('@')
                && identity_tokens.contains(prefix)
            {
                return true;
            }
        }
    }

    if let Some(init) = row
        .initiator
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let lc = init.to_ascii_lowercase();
        if !lc.starts_with("ci/") {
            if identity_tokens.contains(&lc) {
                return true;
            }
            if let Some((prefix, _)) = lc.split_once('@')
                && identity_tokens.contains(prefix)
            {
                return true;
            }
        }
    }

    false
}

/// Filter, rank, and compute 24h KPIs for [`SageStore::get_publish_monitor_runs`].
#[must_use]
pub fn shape_publish_monitor_response(
    kpi_rows: &[RawPublishRunRow],
    candidate_rows: &[RawPublishRunRow],
    owned_slugs: &HashSet<String>,
    identity_tokens: &HashSet<String>,
    query: &PublishMonitorQuery,
    now: DateTime<Utc>,
) -> PublishMonitorRunsResponse {
    let day_ago = now - Duration::hours(24);
    let mut active_count = 0usize;
    let mut my_active_count = 0usize;
    let mut succeeded_24h = 0usize;
    let mut failed_24h = 0usize;

    for r in kpi_rows {
        let stale = is_publish_run_stale(r, now);
        if is_active_publish_status(&r.status) && !stale {
            active_count += 1;
            if is_publish_run_mine(r, owned_slugs, identity_tokens) {
                my_active_count += 1;
            }
        }
        if let Some(started) = r.started_at.as_deref().and_then(parse_timestamp_utc)
            && started >= day_ago
        {
            match r.status.to_ascii_uppercase().as_str() {
                "SUCCESS" | "PARTIAL" => succeeded_24h += 1,
                "FAILED" => failed_24h += 1,
                _ => {}
            }
        }
    }

    let scope_mine = query.scope.trim().eq_ignore_ascii_case("mine");
    let norm_channel = query
        .channel
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "qa" | "dev" | "prod"));
    let norm_status = query
        .status
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty() && s != "ALL");
    let norm_slug = query
        .slug
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let norm_search = query
        .search
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let limit = if query.limit == 0 {
        DEFAULT_LIST_LIMIT
    } else {
        query.limit.clamp(1, MAX_LIST_LIMIT)
    };

    let mut matched: Vec<PublishMonitorRunDto> = Vec::new();
    for r in candidate_rows {
        if scope_mine && !is_publish_run_mine(r, owned_slugs, identity_tokens) {
            continue;
        }
        if let Some(ref ch) = norm_channel
            && !r.channel.eq_ignore_ascii_case(ch)
        {
            continue;
        }
        if let Some(ref st) = norm_status {
            if st == "ACTIVE" {
                if !is_active_publish_status(&r.status) {
                    continue;
                }
            } else if !r.status.eq_ignore_ascii_case(st) {
                continue;
            }
        }
        if let Some(ref sl) = norm_slug
            && !r.slugs.iter().any(|s| s.eq_ignore_ascii_case(sl))
        {
            continue;
        }
        if let Some(ref q) = norm_search {
            let mut hay_parts: Vec<&str> = Vec::new();
            if let Some(ref s) = r.github_run_id {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.source_repo {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.actor {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.initiator {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.trigger_source {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.summary {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.error_summary {
                hay_parts.push(s);
            }
            if let Some(ref s) = r.phase {
                hay_parts.push(s);
            }
            for s in &r.slugs {
                hay_parts.push(s);
            }
            let pr_str = r.pr_number.map(|n| format!("#{n}"));
            if let Some(ref p) = pr_str {
                hay_parts.push(p);
            }
            let hay = hay_parts.join(" ").to_ascii_lowercase();
            if !hay.contains(q) {
                continue;
            }
        }
        matched.push(raw_run_to_dto(r));
    }

    let total_matched = matched.len();
    matched.truncate(limit);

    PublishMonitorRunsResponse {
        runs: matched,
        total_matched,
        active_count,
        my_active_count,
        succeeded_24h,
        failed_24h,
        poll_interval_ms: if active_count > 0 {
            ACTIVE_POLL_INTERVAL_MS
        } else {
            IDLE_POLL_INTERVAL_MS
        },
        server_time: now.to_rfc3339(),
    }
}

/// Parse a JSON array of strings (or comma/whitespace-separated fallback) into lowercase slugs.
#[must_use]
pub fn parse_slug_list(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let items: Vec<String> = if s.starts_with('[') {
        serde_json::from_str::<Vec<String>>(s).unwrap_or_else(|_| {
            s.split([',', ' ', '\t', '\n'])
                .map(ToOwned::to_owned)
                .collect()
        })
    } else {
        s.split([',', ' ', '\t', '\n'])
            .map(ToOwned::to_owned)
            .collect()
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let lc = item.trim().to_ascii_lowercase();
        if !lc.is_empty() && seen.insert(lc.clone()) {
            out.push(lc);
        }
    }
    out
}

/// Extract the first `https://` preview URL from a JSON-encoded `previewUrls` column.
#[must_use]
pub fn parse_first_preview_url(raw: Option<&str>) -> Option<String> {
    let s = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let val: Value = serde_json::from_str(s).ok()?;
    let arr = val.as_array()?;
    for entry in arr {
        if let Some(u) = entry.as_str()
            && u.starts_with("https://")
        {
            return Some(u.to_owned());
        }
        if let Some(u) = entry.get("url").and_then(Value::as_str)
            && u.starts_with("https://")
        {
            return Some(u.to_owned());
        }
    }
    None
}

/// Parse a JSON array of strings (`formerlyKnownAs`, etc.), tolerating empty/invalid strings.
#[must_use]
pub fn parse_json_string_array(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(s).unwrap_or_default()
}

/// Parse RFC 3339 or HANA `YYYY-MM-DD HH:MM:SS[.fff]` timestamps into `DateTime<Utc>`.
#[must_use]
pub fn parse_timestamp_utc(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(ndt.and_utc());
        }
    }
    None
}

/// Add an identity token (and its email prefix if it contains `@`) in lowercase.
pub fn insert_identity_token(tokens: &mut HashSet<String>, raw: Option<&str>) {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let lc = s.to_ascii_lowercase();
    if let Some((prefix, _)) = lc.split_once('@')
        && !prefix.is_empty()
    {
        tokens.insert(prefix.to_owned());
    }
    tokens.insert(lc);
}

// ---------------------------------------------------------------------------
// Shared `StagedRulesVrAnswers` JSON Payload Serialization / Deserialization
// ---------------------------------------------------------------------------

/// Row ready to be inserted into `COM_SAP_DEVELOPERS_IMS_STAGEDRULESVRANSWERS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedRowEntry {
    pub artifact_kind: ArtifactKind,
    pub item_key: String,
    pub step_number: Option<i32>,
    pub payload_json: String,
}

/// Convert a [`SanitizeAndStageResult`] into the exact HANA `StagedRulesVrAnswers` rows
/// compatible with `packages/core/rules-vr-ops.js` and `staged-rules-vr-answers.js`.
#[must_use]
pub fn build_staged_row_entries(result: &SanitizeAndStageResult) -> Vec<StagedRowEntry> {
    let mut rows = Vec::new();
    let stage_rev = &result.stage_revision;

    for v in &result.staged_validations {
        let qid: String = v.question_id.chars().take(100).collect();
        let item_key = format!("{}:{qid}", v.step_number);
        let is_mcq = matches!(
            v.rule_type.to_ascii_lowercase().as_str(),
            "single-choice" | "multiple-choice"
        ) || !v.options.is_empty();

        let option_labels: Vec<&str> = v.options.iter().map(|o| o.label.as_str()).collect();
        let answer_str: Option<String> = if is_mcq {
            let correct: Vec<&str> = v
                .options
                .iter()
                .filter(|o| o.is_correct)
                .map(|o| o.label.as_str())
                .collect();
            if correct.is_empty() {
                v.match_text.clone()
            } else {
                Some(correct.join("\n"))
            }
        } else {
            v.match_text.clone()
        };

        let choice_mode = if is_mcq {
            Some(if v.rule_type.eq_ignore_ascii_case("multiple-choice") {
                "multiple"
            } else {
                "single"
            })
        } else {
            None
        };
        let options_json = if is_mcq {
            serde_json::to_string(&option_labels).ok()
        } else {
            None
        };

        let vr_payload = json!({
            "stageRev": stage_rev,
            "stepNumber": v.step_number,
            "questionId": qid,
            "questionText": v.question_text,
            "ruleType": v.rule_type,
            "questionType": if is_mcq { "MCQ" } else { "TEXT" },
            "choiceMode": choice_mode,
            "options": options_json,
            "correctAnswer": if v.is_ai_spec { Value::Null } else { json!(answer_str) },
            "aiGrading": v.is_ai_spec,
        });
        rows.push(StagedRowEntry {
            artifact_kind: ArtifactKind::VALIDATION_RULE,
            item_key: item_key.clone(),
            step_number: Some(v.step_number),
            payload_json: vr_payload.to_string(),
        });

        if v.is_ai_spec {
            let ai_payload = json!({
                "stageRev": stage_rev,
                "stepNumber": v.step_number,
                "questionId": qid,
                "questionText": v.question_text,
                "correctAnswer": answer_str,
                "ruleType": v.rule_type,
                "aiGrading": true,
                "videoContext": Value::Null,
            });
            rows.push(StagedRowEntry {
                artifact_kind: ArtifactKind::VALIDATE_ANSWER_SPEC,
                item_key,
                step_number: Some(v.step_number),
                payload_json: ai_payload.to_string(),
            });
        }
    }

    for cc in &result.staged_code_checks {
        let hints_arr: Option<Vec<String>> = cc.hints.as_deref().map(|h| {
            h.lines()
                .map(|l| {
                    l.trim()
                        .trim_start_matches('-')
                        .trim_start_matches('*')
                        .trim()
                        .to_owned()
                })
                .filter(|l| !l.is_empty())
                .collect()
        });
        let files_arr: Option<Vec<Value>> = if cc.files.is_empty() {
            None
        } else {
            Some(
                cc.files
                    .iter()
                    .map(|p| json!({ "path": p, "required": true }))
                    .collect(),
            )
        };
        let cc_payload = json!({
            "stageRev": stage_rev,
            "stepNumber": cc.step_number,
            "goal": cc.goal,
            "language": cc.language,
            "hints": hints_arr,
            "allowFileUpload": cc.allow_upload || !cc.files.is_empty(),
            "files": files_arr,
            "referenceSolution": cc.reference_solution,
        });
        rows.push(StagedRowEntry {
            artifact_kind: ArtifactKind::CODECHECK_SPEC,
            item_key: cc.step_number.to_string(),
            step_number: Some(cc.step_number),
            payload_json: cc_payload.to_string(),
        });
    }

    if let Some(ref ctx) = result.staged_grading_context
        && !ctx.trim().is_empty()
    {
        rows.push(StagedRowEntry {
            artifact_kind: ArtifactKind::GRADING_CONTEXT,
            item_key: "context".to_owned(),
            step_number: None,
            payload_json: json!({
                "stageRev": stage_rev,
                "context": ctx,
            })
            .to_string(),
        });
    }

    rows.push(StagedRowEntry {
        artifact_kind: ArtifactKind::STAGE_META,
        item_key: "meta".to_owned(),
        step_number: None,
        payload_json: json!({
            "stageRev": stage_rev,
            "stagedKinds": {
                "VALIDATION_RULE": true,
                "VALIDATE_ANSWER_SPEC": true,
                "CODECHECK_SPEC": true,
                "GRADING_CONTEXT": result.staged_grading_context.is_some(),
            }
        })
        .to_string(),
    });

    rows
}

/// Decode a raw HANA validation rule + optional AI answer spec into a [`StoredValidationRule`].
#[must_use]
pub fn decode_stored_validation_rule(
    step_number: i32,
    question_id: String,
    rule_type: String,
    question_text: String,
    options_raw: Option<&str>,
    correct_answer: Option<String>,
    ai_grading: bool,
) -> StoredValidationRule {
    let lc_type = rule_type.trim().to_ascii_lowercase();
    let is_mcq = matches!(lc_type.as_str(), "single-choice" | "multiple-choice")
        || options_raw.is_some_and(|s| !s.trim().is_empty());

    let clean_answer = correct_answer
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != STORED_SENTINEL);

    let (options, match_text) = if is_mcq {
        let opt_labels = parse_json_string_array(options_raw);
        let correct_set: HashSet<String> = clean_answer
            .as_deref()
            .unwrap_or("")
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        let opts: Vec<McqOption> = opt_labels
            .into_iter()
            .map(|label| {
                let is_correct = correct_set.contains(label.trim());
                McqOption { label, is_correct }
            })
            .collect();
        (opts, clean_answer)
    } else {
        (Vec::new(), clean_answer)
    };

    let grading = if ai_grading && !matches!(lc_type.as_str(), "regex" | "regex-begins-with") {
        Some("ai-judged".to_owned())
    } else {
        None
    };

    StoredValidationRule {
        step_number,
        question_id,
        rule_type,
        question_text,
        options,
        match_text,
        grading,
        is_ai_spec: ai_grading,
        fingerprint: None,
    }
}

/// Decode `StagedRulesVrAnswers` JSON payloads into a [`StoredRulesSnapshot`].
#[must_use]
pub fn decode_staged_rows_to_snapshot(rows: &[(String, String)]) -> StoredRulesSnapshot {
    let mut ai_by_key: HashMap<(i32, String), Value> = HashMap::new();
    let mut vr_vals: Vec<Value> = Vec::new();
    let mut cc_vals: Vec<Value> = Vec::new();
    let mut grading_context: Option<String> = None;

    for (kind, payload_json) in rows {
        let Ok(val) = serde_json::from_str::<Value>(payload_json) else {
            continue;
        };
        match kind.as_str() {
            "VALIDATION_RULE" => vr_vals.push(val),
            "VALIDATE_ANSWER_SPEC" => {
                if let (Some(step), Some(qid)) = (
                    val.get("stepNumber").and_then(Value::as_i64),
                    val.get("questionId").and_then(Value::as_str),
                ) {
                    ai_by_key.insert((step as i32, qid.to_owned()), val);
                }
            }
            "CODECHECK_SPEC" => cc_vals.push(val),
            "GRADING_CONTEXT" => {
                if let Some(ctx) = val
                    .get("context")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    grading_context = Some(ctx.to_owned());
                }
            }
            _ => {}
        }
    }

    let mut seen_keys: HashSet<(i32, String)> = HashSet::new();
    let mut validations: Vec<StoredValidationRule> = Vec::new();

    for val in vr_vals {
        let Some(step_number) = val
            .get("stepNumber")
            .and_then(Value::as_i64)
            .map(|n| n as i32)
        else {
            continue;
        };
        let Some(question_id) = val
            .get("questionId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        let key = (step_number, question_id.clone());
        seen_keys.insert(key.clone());

        let rule_type = val
            .get("ruleType")
            .and_then(Value::as_str)
            .unwrap_or("exact-match")
            .to_owned();
        let question_text = val
            .get("questionText")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let options_str = match val.get("options") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Array(arr)) => serde_json::to_string(arr).ok(),
            _ => None,
        };
        let ai_grading = val
            .get("aiGrading")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || ai_by_key.contains_key(&key);
        let direct_ans = val
            .get("correctAnswer")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let ai_ans = ai_by_key
            .get(&key)
            .and_then(|a| a.get("correctAnswer"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        validations.push(decode_stored_validation_rule(
            step_number,
            question_id,
            rule_type,
            question_text,
            options_str.as_deref(),
            ai_ans.or(direct_ans),
            ai_grading,
        ));
    }

    // Include any AI-only answer specs that had no corresponding VALIDATION_RULE row.
    for (key, val) in ai_by_key {
        if seen_keys.contains(&key) {
            continue;
        }
        let rule_type = val
            .get("ruleType")
            .and_then(Value::as_str)
            .unwrap_or("exact-match")
            .to_owned();
        let question_text = val
            .get("questionText")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let answer = val
            .get("correctAnswer")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        validations.push(decode_stored_validation_rule(
            key.0,
            key.1,
            rule_type,
            question_text,
            None,
            answer,
            true,
        ));
    }

    validations.sort_by(|a, b| {
        a.step_number
            .cmp(&b.step_number)
            .then_with(|| a.question_id.cmp(&b.question_id))
    });

    let mut code_checks: Vec<StoredCodeCheck> = Vec::new();
    for val in cc_vals {
        let Some(step_number) = val
            .get("stepNumber")
            .and_then(Value::as_i64)
            .map(|n| n as i32)
        else {
            continue;
        };
        let goal = val
            .get("goal")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let language = val
            .get("language")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let hints = decode_hints_value(val.get("hints"));
        let files = decode_files_value(val.get("files"));
        let allow_upload = val
            .get("allowFileUpload")
            .and_then(Value::as_bool)
            .unwrap_or(!files.is_empty());
        let reference_solution = val
            .get("referenceSolution")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .filter(|s| !s.trim().is_empty() && s.trim() != STORED_SENTINEL);
        code_checks.push(StoredCodeCheck {
            step_number,
            goal,
            language,
            hints,
            files,
            allow_upload,
            reference_solution,
        });
    }
    code_checks.sort_by_key(|c| c.step_number);

    StoredRulesSnapshot {
        validations,
        code_checks,
        grading_context,
    }
}

/// Decode `hints` column/JSON (either a JSON array of strings or plain text) into a bullet string.
#[must_use]
pub fn decode_hints_value(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.starts_with('[') {
                serde_json::from_str::<Vec<String>>(trimmed)
                    .ok()
                    .map(|arr| {
                        arr.into_iter()
                            .map(|h| format!("- {}", h.trim()))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .filter(|s| !s.is_empty())
            } else {
                Some(trimmed.to_owned())
            }
        }
        Some(Value::Array(arr)) => {
            let lines: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(|h| format!("- {}", h.trim()))
                .filter(|l| l.len() > 2)
                .collect();
            (!lines.is_empty()).then(|| lines.join("\n"))
        }
        _ => None,
    }
}

/// Decode `files` column/JSON (array of `{path, required}` or array of strings) into `Vec<String>`.
#[must_use]
pub fn decode_files_value(val: Option<&Value>) -> Vec<String> {
    let parsed_arr = match val {
        Some(Value::Array(arr)) => arr.clone(),
        Some(Value::String(s)) => serde_json::from_str::<Vec<Value>>(s).unwrap_or_default(),
        _ => return Vec::new(),
    };
    parsed_arr
        .into_iter()
        .filter_map(|item| match item {
            Value::String(s) => (!s.trim().is_empty()).then(|| s.trim().to_owned()),
            Value::Object(map) => map
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            _ => None,
        })
        .collect()
}
