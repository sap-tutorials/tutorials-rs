//! In-memory [`SageStore`] implementation for offline unit & HTTP integration tests.
//!
//! Exposes ergonomic synchronous `add_*` seed helpers so `bins/tutorials-sage-rs` can run
//! exhaustive offline HTTP tests without SAP HANA connectivity.

use crate::error::SageDbError;
use crate::models::{
    MyOwnedTutorialRow, PublishMonitorLogEntry, PublishMonitorQuery, PublishMonitorRunDetail,
    PublishMonitorRunDto, PublishMonitorRunsResponse, ReviewTutorialResult, SageReleaseAsset,
    SageVersionResponse, SaveRulesVrResponse, SnoozeTutorialResult, TagRow,
};
use crate::policy::{ResolvedAuthor, is_valid_sap_id};
use crate::store::{
    MAX_DETAIL_LOGS, RawPublishRunRow, SageReleaseRecord, SageStore,
    compute_min_required_sage_version, evaluate_sage_version, insert_identity_token,
    raw_run_to_dto, select_effective_latest_release, shape_publish_monitor_response,
    try_normalize_sage_version,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use tutorials_naming::{NamingEntry, NamingRule};
use tutorials_rules_vr::{
    HydrateResult, StoredRulesSnapshot, hydrate_rules_vr as ops_hydrate_rules_vr,
    sanitize_and_prepare_stage,
};

// ---------------------------------------------------------------------------
// Seed record types
// ---------------------------------------------------------------------------

/// Seed record for a `Users` row in [`InMemorySageStore`].
#[derive(Debug, Clone, Default)]
pub struct SeedAuthorUser {
    pub id: String,
    pub sap_id: Option<String>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub display_name: Option<String>,
    pub github_login: Option<String>,
    pub anonymized_at: Option<String>,
}

impl SeedAuthorUser {
    fn computed_display_name(&self) -> Option<String> {
        if let Some(dn) = self.display_name.as_deref().map(str::trim)
            && !dn.is_empty()
        {
            return Some(dn.to_owned());
        }
        let full = format!(
            "{} {}",
            self.first_name.as_deref().unwrap_or(""),
            self.last_name.as_deref().unwrap_or("")
        );
        let trimmed = full.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
}

/// Seed record for a `Tutorials` + `TutorialMeta` row in [`InMemorySageStore`].
#[derive(Debug, Clone, Default)]
pub struct SeedTutorial {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub status: Option<String>,
    pub primary_tag: Option<String>,
    pub repository_name: Option<String>,
    pub reviewed_date: Option<String>,
    pub notification_date: Option<String>,
    pub notification_number: i32,
    /// When `false`, simulates a tutorial without a `TutorialMeta` row (`review`/`snooze` -> 404).
    pub has_meta: bool,
}

#[derive(Debug, Default)]
struct MemoryState {
    users: HashMap<String, SeedAuthorUser>,
    user_identities: HashMap<(String, String), String>,
    erased_fingerprints: HashSet<String>,
    tutorials: HashMap<String, SeedTutorial>,
    /// `(user_id, tutorial_id) -> best_priority`
    ownerships: HashMap<(String, String), i32>,
    tags: Vec<TagRow>,
    naming_entries: Vec<NamingEntry>,
    naming_rules: Vec<NamingRule>,
    live_rules_vr: HashMap<String, StoredRulesSnapshot>,
    staged_rules_vr: HashMap<String, StoredRulesSnapshot>,
    staged_revisions: HashMap<String, String>,
    publish_runs: HashMap<String, RawPublishRunRow>,
    publish_logs: HashMap<String, Vec<PublishMonitorLogEntry>>,
    sage_releases: Vec<SageReleaseRecord>,
    /// `version -> asset bytes`
    sage_assets: HashMap<String, Vec<u8>>,
    active_shell_html: Option<String>,
}

/// Thread-safe in-memory [`SageStore`] for unit and HTTP integration tests.
#[derive(Debug, Clone, Default)]
pub struct InMemorySageStore {
    state: Arc<RwLock<MemoryState>>,
}

impl InMemorySageStore {
    /// Create an empty [`InMemorySageStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the active `__shell__` HTML returned by `load_active_shell_html`.
    pub fn set_active_shell_html(&self, html: impl Into<String>) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.active_shell_html = Some(html.into());
        self
    }

    /// Seed a `Users` row.
    pub fn add_user(&self, user: SeedAuthorUser) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.users.insert(user.id.clone(), user);
        self
    }

    /// Seed a `(issuer, subject) -> user_id` row in `UserIdentities`.
    pub fn add_user_identity(
        &self,
        issuer: impl Into<String>,
        subject: impl Into<String>,
        user_id: impl Into<String>,
    ) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.user_identities
            .insert((issuer.into(), subject.into()), user_id.into());
        self
    }

    /// Seed a `PrincipalErasureDecisions` fingerprint (causes `resolve_author_user` to fail closed with 403).
    pub fn add_erased_principal(&self, fingerprint: impl Into<String>) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.erased_fingerprints.insert(fingerprint.into());
        self
    }

    /// Seed a `Tutorials` (+ optional `TutorialMeta`) row.
    pub fn add_tutorial(&self, mut tutorial: SeedTutorial) -> &Self {
        tutorial.slug = tutorial.slug.trim().to_ascii_lowercase();
        let mut s = self.state.write().expect("lock poisoned");
        s.tutorials.insert(tutorial.id.clone(), tutorial);
        self
    }

    /// Seed a `MyTutorialsView` ownership association `(user_id, tutorial_id, best_priority)`.
    pub fn add_ownership(
        &self,
        user_id: impl Into<String>,
        tutorial_id: impl Into<String>,
        best_priority: i32,
    ) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.ownerships
            .insert((user_id.into(), tutorial_id.into()), best_priority);
        self
    }

    /// Convenience helper: seeds both a tutorial with `TutorialMeta` AND an ownership link for `user_id`.
    pub fn add_owned_tutorial(&self, user_id: impl Into<String>, row: MyOwnedTutorialRow) -> &Self {
        let uid = user_id.into();
        let tid = row.id.clone();
        let prio = if row.best_priority == 0 {
            1
        } else {
            row.best_priority
        };
        self.add_tutorial(SeedTutorial {
            id: row.id,
            slug: row.slug,
            title: row.title,
            status: row.status,
            primary_tag: row.primary_tag,
            repository_name: row.repository_name,
            reviewed_date: row.reviewed_date,
            notification_date: row.notification_date,
            notification_number: row.notification_number,
            has_meta: true,
        });
        self.add_ownership(uid, tid, prio)
    }

    /// Seed a read-only taxonomy tag.
    pub fn add_tag(&self, tag: TagRow) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.tags.push(tag);
        self
    }

    /// Seed a SAP Naming Center catalog entry.
    pub fn add_naming_entry(&self, entry: NamingEntry) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.naming_entries.push(entry);
        self
    }

    /// Seed a flattened SAP Naming Center rule.
    pub fn add_naming_rule(&self, rule: NamingRule) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.naming_rules.push(rule);
        self
    }

    /// Seed live Production `rules.vr` rows for `slug`.
    pub fn add_live_rules_vr(&self, slug: &str, snapshot: StoredRulesSnapshot) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.live_rules_vr
            .insert(slug.trim().to_ascii_lowercase(), snapshot);
        self
    }

    /// Seed `StagedRulesVrAnswers` rows for `slug`.
    pub fn add_staged_rules_vr(
        &self,
        slug: &str,
        snapshot: StoredRulesSnapshot,
        stage_revision: Option<String>,
    ) -> &Self {
        let lc = slug.trim().to_ascii_lowercase();
        let mut s = self.state.write().expect("lock poisoned");
        s.staged_rules_vr.insert(lc.clone(), snapshot);
        if let Some(rev) = stage_revision {
            s.staged_revisions.insert(lc, rev);
        }
        self
    }

    /// Inspect the currently staged `rules.vr` snapshot for `slug` (test helper).
    #[must_use]
    pub fn get_staged_rules_vr(&self, slug: &str) -> Option<StoredRulesSnapshot> {
        let s = self.state.read().expect("lock poisoned");
        s.staged_rules_vr
            .get(&slug.trim().to_ascii_lowercase())
            .cloned()
    }

    /// Inspect the current `# @ims-stage` revision token for `slug` (test helper).
    #[must_use]
    pub fn get_staged_revision(&self, slug: &str) -> Option<String> {
        let s = self.state.read().expect("lock poisoned");
        s.staged_revisions
            .get(&slug.trim().to_ascii_lowercase())
            .cloned()
    }

    /// Seed a raw `ContentPublishRuns` row.
    pub fn add_publish_run(&self, mut run: RawPublishRunRow) -> &Self {
        run.slugs = run
            .slugs
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mut s = self.state.write().expect("lock poisoned");
        s.publish_runs.insert(run.id.clone(), run);
        self
    }

    /// Convenience helper: seed a publish run directly from a [`PublishMonitorRunDto`].
    pub fn add_publish_run_dto(&self, dto: PublishMonitorRunDto) -> &Self {
        let mut slugs = dto.slugs;
        if slugs.is_empty()
            && let Some(ref primary) = dto.slug
        {
            slugs.push(primary.clone());
        }
        self.add_publish_run(RawPublishRunRow {
            id: dto.id,
            github_run_id: dto.github_run_id,
            channel: dto.channel,
            status: dto.status,
            phase: dto.phase,
            progress_pct: dto.progress_pct,
            trigger_source: dto.trigger_source,
            slugs,
            preview_url: dto.preview_url,
            actor: dto.initiated_by.clone(),
            initiator: dto.initiated_by,
            source_repo: None,
            pr_number: None,
            summary: None,
            error_summary: dto.error_summary,
            started_at: dto.started_at.clone(),
            completed_at: dto.completed_at,
            last_heartbeat_at: dto.started_at.clone(),
            created_at: dto.started_at,
            modified_at: None,
        })
    }

    /// Seed a `ContentPublishRunLogs` entry for `run_id`.
    pub fn add_publish_log(&self, run_id: impl Into<String>, log: PublishMonitorLogEntry) -> &Self {
        let mut s = self.state.write().expect("lock poisoned");
        s.publish_logs.entry(run_id.into()).or_default().push(log);
        self
    }

    /// Seed a `SageReleases` row and optional `.vsix` binary bytes.
    pub fn add_sage_release(
        &self,
        mut release: SageReleaseRecord,
        asset_bytes: Option<Vec<u8>>,
    ) -> &Self {
        let norm_ver =
            try_normalize_sage_version(&release.version).unwrap_or_else(|| release.version.clone());
        release.version = norm_ver.clone();
        if let Some(bytes) = asset_bytes {
            release.has_asset = true;
            if release.byte_size.is_none() {
                release.byte_size = Some(bytes.len() as u64);
            }
            let mut s = self.state.write().expect("lock poisoned");
            s.sage_assets.insert(norm_ver, bytes);
            s.sage_releases.push(release);
        } else {
            let mut s = self.state.write().expect("lock poisoned");
            s.sage_releases.push(release);
        }
        self
    }
}

#[async_trait]
impl SageStore for InMemorySageStore {
    async fn health_check(&self) -> Result<(), SageDbError> {
        Ok(())
    }

    async fn resolve_author_user(
        &self,
        issuer: &str,
        subject: &str,
        sap_id: &str,
        email: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<Option<ResolvedAuthor>, SageDbError> {
        let s = self.state.read().expect("lock poisoned");

        if let Some(fp) = fingerprint.map(str::trim).filter(|fp| !fp.is_empty())
            && s.erased_fingerprints.contains(fp)
        {
            return Err(SageDbError::Forbidden(
                "principal has an active erasure decision".into(),
            ));
        }

        let mut found: Option<&SeedAuthorUser> = None;

        // Tier 1: (issuer, subject) in UserIdentities
        if !issuer.is_empty()
            && !subject.is_empty()
            && let Some(uid) = s
                .user_identities
                .get(&(issuer.to_owned(), subject.to_owned()))
            && let Some(u) = s.users.get(uid)
            && u.anonymized_at.is_none()
        {
            found = Some(u);
        }

        // Tier 2: canonical SAP ID in Users (never auto-links by email, #3306)
        if found.is_none() && is_valid_sap_id(sap_id) {
            found = s
                .users
                .values()
                .find(|u| u.anonymized_at.is_none() && u.sap_id.as_deref() == Some(sap_id));
        }

        Ok(found.map(|u| ResolvedAuthor {
            db_user_id: u.id.clone(),
            sap_id: u.sap_id.clone().unwrap_or_else(|| sap_id.to_owned()),
            email: u.email.clone().or_else(|| email.map(ToOwned::to_owned)),
            display_name: u.computed_display_name(),
            principal_fingerprint: fingerprint.map(ToOwned::to_owned),
        }))
    }

    async fn get_my_owned_tutorials(
        &self,
        user_id: &str,
    ) -> Result<Vec<MyOwnedTutorialRow>, SageDbError> {
        let s = self.state.read().expect("lock poisoned");
        let mut rows: Vec<MyOwnedTutorialRow> = s
            .ownerships
            .iter()
            .filter_map(|((uid, tid), &prio)| {
                if uid != user_id || !matches!(prio, 1 | 3 | 4) {
                    return None;
                }
                let tut = s.tutorials.get(tid)?;
                if !tut.has_meta {
                    return None;
                }
                if matches!(tut.status.as_deref(), Some("INACTIVE" | "DELETED")) {
                    return None;
                }
                Some(MyOwnedTutorialRow {
                    id: tut.id.clone(),
                    slug: tut.slug.clone(),
                    title: tut.title.clone(),
                    status: tut.status.clone(),
                    primary_tag: tut.primary_tag.clone(),
                    repository_name: tut.repository_name.clone(),
                    reviewed_date: tut.reviewed_date.clone(),
                    notification_date: tut.notification_date.clone(),
                    notification_number: tut.notification_number,
                    best_priority: prio,
                })
            })
            .collect();

        rows.sort_by(|a, b| a.slug.cmp(&b.slug).then_with(|| a.id.cmp(&b.id)));
        Ok(rows)
    }

    async fn list_tags(
        &self,
        top: Option<usize>,
        skip: Option<usize>,
    ) -> Result<Vec<TagRow>, SageDbError> {
        let s = self.state.read().expect("lock poisoned");
        let iter = s.tags.iter().skip(skip.unwrap_or(0)).cloned();
        Ok(match top {
            Some(n) => iter.take(n).collect(),
            None => iter.collect(),
        })
    }

    async fn is_slug_available(&self, slug: &str) -> Result<bool, SageDbError> {
        let lc = slug.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return Err(SageDbError::BadRequest(
                "slug must be a non-empty string".into(),
            ));
        }
        let s = self.state.read().expect("lock poisoned");
        let exists = s.tutorials.values().any(|t| t.slug == lc);
        Ok(!exists)
    }

    async fn review_tutorial(
        &self,
        user_id: &str,
        tutorial_id: &str,
    ) -> Result<ReviewTutorialResult, SageDbError> {
        let mut s = self.state.write().expect("lock poisoned");
        if !s
            .ownerships
            .contains_key(&(user_id.to_owned(), tutorial_id.to_owned()))
        {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }
        let Some(tut) = s.tutorials.get_mut(tutorial_id) else {
            return Err(SageDbError::NotFound(format!(
                "TutorialMeta not found for tutorial: {tutorial_id}"
            )));
        };
        if !tut.has_meta {
            return Err(SageDbError::NotFound(format!(
                "TutorialMeta not found for tutorial: {tutorial_id}"
            )));
        }
        let now = Utc::now().to_rfc3339();
        tut.reviewed_date = Some(now.clone());
        tut.notification_number = 0;
        tut.notification_date = None;
        Ok(ReviewTutorialResult {
            reviewed_date: now,
            notification_number: 0,
        })
    }

    async fn snooze_tutorial(
        &self,
        user_id: &str,
        tutorial_id: &str,
        days: i32,
    ) -> Result<SnoozeTutorialResult, SageDbError> {
        if !(1..=365).contains(&days) {
            return Err(SageDbError::BadRequest(
                "days must be an integer in [1, 365]".into(),
            ));
        }
        let mut s = self.state.write().expect("lock poisoned");
        if !s
            .ownerships
            .contains_key(&(user_id.to_owned(), tutorial_id.to_owned()))
        {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }
        let Some(tut) = s.tutorials.get_mut(tutorial_id) else {
            return Err(SageDbError::NotFound(format!(
                "TutorialMeta not found for tutorial: {tutorial_id}"
            )));
        };
        if !tut.has_meta {
            return Err(SageDbError::NotFound(format!(
                "TutorialMeta not found for tutorial: {tutorial_id}"
            )));
        }
        let snooze_until = (Utc::now() + Duration::days(i64::from(days))).to_rfc3339();
        tut.notification_date = Some(snooze_until.clone());
        Ok(SnoozeTutorialResult {
            notification_date: snooze_until,
            notification_number: tut.notification_number,
        })
    }

    async fn load_naming_corpus(&self) -> Result<(Vec<NamingRule>, Vec<NamingEntry>), SageDbError> {
        let s = self.state.read().expect("lock poisoned");
        Ok((s.naming_rules.clone(), s.naming_entries.clone()))
    }

    async fn hydrate_rules_vr(
        &self,
        user_id: &str,
        slug: &str,
        rules_vr_content: Option<&str>,
    ) -> Result<HydrateResult, SageDbError> {
        let lc = slug.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return Err(SageDbError::BadRequest(
                "slug must be a non-empty string".into(),
            ));
        }
        let s = self.state.read().expect("lock poisoned");
        let Some(tut) = s.tutorials.values().find(|t| t.slug == lc) else {
            return Err(SageDbError::NotFound(format!("Tutorial '{lc}' not found")));
        };
        if !s
            .ownerships
            .contains_key(&(user_id.to_owned(), tut.id.clone()))
        {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }

        let staged = s.staged_rules_vr.get(&lc).cloned().unwrap_or_default();
        let live = s.live_rules_vr.get(&lc);
        let result = ops_hydrate_rules_vr(rules_vr_content, &staged, live)?;
        Ok(result)
    }

    async fn save_rules_vr_answers(
        &self,
        user_id: &str,
        slug: &str,
        rules_vr_content: &str,
    ) -> Result<SaveRulesVrResponse, SageDbError> {
        let lc = slug.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return Err(SageDbError::BadRequest(
                "slug must be a non-empty string".into(),
            ));
        }
        let mut s = self.state.write().expect("lock poisoned");
        let Some(tut_id) = s
            .tutorials
            .values()
            .find(|t| t.slug == lc)
            .map(|t| t.id.clone())
        else {
            return Err(SageDbError::NotFound(format!("Tutorial '{lc}' not found")));
        };
        if !s.ownerships.contains_key(&(user_id.to_owned(), tut_id)) {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }

        let existing_staged = s.staged_rules_vr.get(&lc).cloned().unwrap_or_default();
        let live = s.live_rules_vr.get(&lc);
        let res = sanitize_and_prepare_stage(rules_vr_content, &existing_staged, live)?;

        // Atomically replace staged rows for `lc`.
        s.staged_rules_vr.insert(
            lc.clone(),
            StoredRulesSnapshot {
                validations: res.staged_validations,
                code_checks: res.staged_code_checks,
                grading_context: res.staged_grading_context,
            },
        );
        s.staged_revisions.insert(lc, res.stage_revision);

        Ok(SaveRulesVrResponse {
            sanitized_content: res.sanitized_content,
            saved_validation_rules: res.saved_validation_rules,
            saved_ai_specs: res.saved_ai_specs,
            had_cleartext_answers: res.had_cleartext_answers,
        })
    }

    async fn get_publish_monitor_runs(
        &self,
        user_id: &str,
        sap_id: &str,
        query: PublishMonitorQuery,
    ) -> Result<PublishMonitorRunsResponse, SageDbError> {
        let s = self.state.read().expect("lock poisoned");

        let mut owned_slugs = HashSet::new();
        for ((uid, tid), &prio) in &s.ownerships {
            if uid == user_id
                && matches!(prio, 1 | 3 | 4)
                && let Some(tut) = s.tutorials.get(tid)
            {
                owned_slugs.insert(tut.slug.clone());
            }
        }

        let mut identity_tokens = HashSet::new();
        insert_identity_token(&mut identity_tokens, Some(user_id));
        insert_identity_token(&mut identity_tokens, Some(sap_id));
        if let Some(u) = s.users.get(user_id) {
            insert_identity_token(&mut identity_tokens, u.email.as_deref());
            insert_identity_token(&mut identity_tokens, u.sap_id.as_deref());
            insert_identity_token(&mut identity_tokens, u.github_login.as_deref());
            insert_identity_token(&mut identity_tokens, u.computed_display_name().as_deref());
        }

        let mut all_runs: Vec<RawPublishRunRow> = s.publish_runs.values().cloned().collect();
        all_runs.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(shape_publish_monitor_response(
            &all_runs,
            &all_runs,
            &owned_slugs,
            &identity_tokens,
            &query,
            Utc::now(),
        ))
    }

    async fn get_publish_monitor_run_detail(
        &self,
        run_id: &str,
    ) -> Result<PublishMonitorRunDetail, SageDbError> {
        let key = run_id.trim();
        if key.is_empty() {
            return Err(SageDbError::BadRequest("runId is required".into()));
        }
        let s = self.state.read().expect("lock poisoned");
        let run = s
            .publish_runs
            .get(key)
            .or_else(|| {
                s.publish_runs
                    .values()
                    .find(|r| r.github_run_id.as_deref() == Some(key))
            })
            .ok_or_else(|| SageDbError::NotFound(format!("Publish run '{key}' not found")))?;

        let mut logs = s.publish_logs.get(&run.id).cloned().unwrap_or_default();
        logs.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then_with(|| a.seq.cmp(&b.seq))
        });
        logs.truncate(MAX_DETAIL_LOGS);

        Ok(PublishMonitorRunDetail {
            run: raw_run_to_dto(run),
            logs,
        })
    }

    async fn get_min_required_sage_version(&self) -> Result<Option<String>, SageDbError> {
        let s = self.state.read().expect("lock poisoned");
        Ok(compute_min_required_sage_version(&s.sage_releases))
    }

    async fn get_sage_version_info(
        &self,
        current_version: Option<&str>,
    ) -> Result<SageVersionResponse, SageDbError> {
        let s = self.state.read().expect("lock poisoned");
        Ok(evaluate_sage_version(&s.sage_releases, current_version))
    }

    async fn load_sage_release_asset(
        &self,
        version: &str,
    ) -> Result<SageReleaseAsset, SageDbError> {
        let raw = version.trim();
        if raw.is_empty() {
            return Err(SageDbError::NotFound(
                "Requested SAGE release not found".into(),
            ));
        }

        let s = self.state.read().expect("lock poisoned");
        let release = if raw.eq_ignore_ascii_case("latest") {
            select_effective_latest_release(&s.sage_releases)
        } else {
            let norm = try_normalize_sage_version(raw).unwrap_or_else(|| raw.to_owned());
            s.sage_releases
                .iter()
                .find(|r| r.has_asset && r.version == norm)
                .cloned()
        }
        .ok_or_else(|| SageDbError::NotFound(format!("SAGE release '{raw}' not found")))?;

        let bytes = s
            .sage_assets
            .get(&release.version)
            .cloned()
            .ok_or_else(|| {
                SageDbError::NotFound(format!(
                    "SAGE release binary for '{}' not found",
                    release.version
                ))
            })?;

        let filename = release
            .filename
            .clone()
            .filter(|f| !f.trim().is_empty())
            .unwrap_or_else(|| format!("sage-tutorial-extension-{}.vsix", release.version));
        let content_type = release
            .mime_type
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let byte_size = Some(release.byte_size.unwrap_or(bytes.len() as u64));

        Ok(SageReleaseAsset {
            version: release.version,
            filename,
            content_hash: release.content_hash,
            byte_size,
            content_type,
            bytes,
        })
    }

    async fn load_active_shell_html(&self) -> Result<Option<String>, SageDbError> {
        let s = self.state.read().expect("lock poisoned");
        Ok(s.active_shell_html.clone())
    }
}
