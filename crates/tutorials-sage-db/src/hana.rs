//! Production SAP HANA [`HanaSageStore`] wrapping [`sap_hdbhelper_pool::HanaPool`].
//!
//! Queries `"COM_SAP_DEVELOPERS_IMS_*"` tables via pure-async `hdbconnect_async`
//! parameterized prepared statements. Honors HANA LOB rules (dedicated single-column
//! BLOB reads via `into_bytes().await`, NCLOB reads via `into_string().await` or
//! `TO_NVARCHAR(SUBSTRING(...))`), atomic transactions for `StagedRulesVrAnswers`
//! replacement, and `ANONYMIZEDAT IS NULL` privacy gates.

use crate::error::SageDbError;
use crate::models::{
    MyOwnedTutorialRow, PublishMonitorLogEntry, PublishMonitorQuery, PublishMonitorRunDetail,
    PublishMonitorRunsResponse, ReviewTutorialResult, SageReleaseAsset, SageVersionResponse,
    SaveRulesVrResponse, SnoozeTutorialResult, TagRow,
};
use crate::policy::{ResolvedAuthor, is_valid_sap_id};
use crate::s3::S3ObjectStore;
use crate::store::{
    MAX_DETAIL_LOGS, RawPublishRunRow, SageReleaseRecord, SageStore, build_staged_row_entries,
    compute_min_required_sage_version, decode_files_value, decode_hints_value,
    decode_staged_rows_to_snapshot, decode_stored_validation_rule, evaluate_sage_version,
    insert_identity_token, parse_first_preview_url, parse_json_string_array, parse_slug_list,
    raw_run_to_dto, select_effective_latest_release, shape_publish_monitor_response,
    try_normalize_sage_version,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use sap_hdbhelper_pool::hdbconnect_async::{HdbResponse, HdbReturnValue, HdbValue, ResultSet, Row};
use sap_hdbhelper_pool::{HanaPool, PooledHana};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use tutorials_naming::{NamingEntry, NamingRule, NamingTermMappingItem};
use tutorials_rules_vr::{
    HydrateResult, STORED_SENTINEL, StoredCodeCheck, StoredRulesSnapshot, StoredValidationRule,
    hydrate_rules_vr as ops_hydrate_rules_vr, sanitize_and_prepare_stage,
};

/// Core IMS HANA table prefix.
const P: &str = "COM_SAP_DEVELOPERS_IMS";

/// SAP HANA implementation of [`SageStore`] backed by [`sap_hdbhelper_pool::HanaPool`].
#[derive(Clone)]
pub struct HanaSageStore {
    pool: HanaPool,
    object_store: Option<S3ObjectStore>,
}

impl HanaSageStore {
    /// Wrap a [`HanaPool`] in a [`HanaSageStore`].
    #[must_use]
    pub fn new(pool: HanaPool) -> Self {
        Self {
            pool,
            object_store: None,
        }
    }

    /// Attach an [`S3ObjectStore`] for reading S3-backed `@cap-js/attachments` binaries.
    #[must_use]
    pub fn with_object_store(mut self, object_store: S3ObjectStore) -> Self {
        self.object_store = Some(object_store);
        self
    }

    /// Borrow the underlying [`HanaPool`].
    #[must_use]
    pub fn pool(&self) -> &HanaPool {
        &self.pool
    }

    async fn load_active_user_by_id(
        conn: &PooledHana,
        user_id: &str,
    ) -> Result<Option<DbUserRow>, SageDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "ID", "UUID", "SAPID", "EMAIL", "FIRSTNAME", "LASTNAME", "DISPLAYNAME", "GITHUBLOGIN" FROM "{P}_USERS" WHERE ("ID" = ? OR "UUID" = ?) AND "ANONYMIZEDAT" IS NULL"#
        );
        let mut rs = exec_query_params(
            conn,
            &sql,
            vec![
                HdbValue::STRING(user_id.to_owned()),
                HdbValue::STRING(user_id.to_owned()),
            ],
        )
        .await?;
        decode_user_row(&mut rs).await
    }

    async fn load_active_user_by_sap_id(
        conn: &PooledHana,
        sap_id: &str,
    ) -> Result<Option<DbUserRow>, SageDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "ID", "UUID", "SAPID", "EMAIL", "FIRSTNAME", "LASTNAME", "DISPLAYNAME", "GITHUBLOGIN" FROM "{P}_USERS" WHERE "SAPID" = ? AND "ANONYMIZEDAT" IS NULL"#
        );
        let mut rs =
            exec_query_params(conn, &sql, vec![HdbValue::STRING(sap_id.to_owned())]).await?;
        decode_user_row(&mut rs).await
    }

    async fn has_erasure_decision(
        conn: &PooledHana,
        fingerprint: &str,
    ) -> Result<bool, SageDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "ID" FROM "{P}_PRINCIPALERASUREDECISIONS" WHERE "FINGERPRINT" = ?"#
        );
        let mut rs =
            exec_query_params(conn, &sql, vec![HdbValue::STRING(fingerprint.to_owned())]).await?;
        Ok(rs.next_row().await?.is_some())
    }

    async fn assert_ownership(
        conn: &PooledHana,
        user_id: &str,
        tutorial_id: &str,
    ) -> Result<bool, SageDbError> {
        let sql = format!(
            r#"SELECT TOP 1 m."TUTORIAL_ID" FROM "{P}_MYTUTORIALSVIEW" m INNER JOIN "{P}_USERS" u ON u."UUID" = m."USERID" WHERE m."TUTORIAL_ID" = ? AND (u."ID" = ? OR u."UUID" = ?) AND u."ANONYMIZEDAT" IS NULL"#
        );
        let mut rs = exec_query_params(
            conn,
            &sql,
            vec![
                HdbValue::STRING(tutorial_id.to_owned()),
                HdbValue::STRING(user_id.to_owned()),
                HdbValue::STRING(user_id.to_owned()),
            ],
        )
        .await?;
        Ok(rs.next_row().await?.is_some())
    }

    async fn find_tutorial_id_by_slug(
        conn: &PooledHana,
        lc_slug: &str,
    ) -> Result<Option<String>, SageDbError> {
        let sql = format!(r#"SELECT TOP 1 "ID" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ?"#);
        let mut rs =
            exec_query_params(conn, &sql, vec![HdbValue::STRING(lc_slug.to_owned())]).await?;
        match rs.next_row().await? {
            Some(row) => next_opt_string(&mut row.into_iter()).await,
            None => Ok(None),
        }
    }

    async fn load_live_rules_snapshot(
        conn: &PooledHana,
        tutorial_id: &str,
    ) -> Result<StoredRulesSnapshot, SageDbError> {
        // 1. ValidateAnswerSpecs (AI-graded answers)
        let ai_sql = format!(
            r#"SELECT "STEPNUMBER", "QUESTIONID", "QUESTIONTEXT", "CORRECTANSWER", "RULETYPE", "AIGRADING" FROM "{P}_VALIDATEANSWERSPECS" WHERE "TUTORIAL_ID" = ?"#
        );
        let mut rs = exec_query_params(
            conn,
            &ai_sql,
            vec![HdbValue::STRING(tutorial_id.to_owned())],
        )
        .await?;
        struct AiSpecRow {
            question_text: String,
            correct_answer: Option<String>,
            rule_type: String,
        }
        let mut ai_by_key: HashMap<(i32, String), AiSpecRow> = HashMap::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(step) = next_opt_i32(&mut iter).await? else {
                continue;
            };
            let Some(qid) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let qtext = next_opt_string(&mut iter).await?.unwrap_or_default();
            let ans = next_opt_string(&mut iter).await?;
            let rtype = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| "exact-match".to_owned());
            let _ai = next_opt_bool(&mut iter).await?;
            ai_by_key.insert(
                (step, qid),
                AiSpecRow {
                    question_text: qtext,
                    correct_answer: ans,
                    rule_type: rtype,
                },
            );
        }
        drop(rs);

        // 2. TutorialValidationRules
        let vr_sql = format!(
            r#"SELECT "STEPNUMBER", "QUESTIONID", "QUESTIONTEXT", "RULETYPE", "OPTIONS", "CORRECTANSWER", "AIGRADING" FROM "{P}_TUTORIALVALIDATIONRULES" WHERE "TUTORIAL_ID" = ?"#
        );
        let mut rs = exec_query_params(
            conn,
            &vr_sql,
            vec![HdbValue::STRING(tutorial_id.to_owned())],
        )
        .await?;
        let mut validations: Vec<StoredValidationRule> = Vec::new();
        let mut seen_keys: HashSet<(i32, String)> = HashSet::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(step) = next_opt_i32(&mut iter).await? else {
                continue;
            };
            let Some(qid) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let qtext = next_opt_string(&mut iter).await?.unwrap_or_default();
            let rtype = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| "exact-match".to_owned());
            let opts = next_opt_string(&mut iter).await?;
            let direct_ans = next_opt_string(&mut iter).await?;
            let ai_flag = next_opt_bool(&mut iter).await?.unwrap_or(false);

            let key = (step, qid.clone());
            seen_keys.insert(key.clone());
            let ai_spec = ai_by_key.get(&key);
            let is_ai = ai_flag || ai_spec.is_some();
            let ans = ai_spec
                .and_then(|s| s.correct_answer.clone())
                .or(direct_ans);

            validations.push(decode_stored_validation_rule(
                step,
                qid,
                rtype,
                qtext,
                opts.as_deref(),
                ans,
                is_ai,
            ));
        }
        drop(rs);

        for ((step, qid), spec) in ai_by_key {
            if seen_keys.contains(&(step, qid.clone())) {
                continue;
            }
            validations.push(decode_stored_validation_rule(
                step,
                qid,
                spec.rule_type,
                spec.question_text,
                None,
                spec.correct_answer,
                true,
            ));
        }
        validations.sort_by(|a, b| {
            a.step_number
                .cmp(&b.step_number)
                .then_with(|| a.question_id.cmp(&b.question_id))
        });

        // 3. CodeCheckSpecs
        let cc_sql = format!(
            r#"SELECT "STEPNUMBER", "GOAL", "LANGUAGE", "HINTS", "ALLOWFILEUPLOAD", "FILES", "REFERENCESOLUTION" FROM "{P}_CODECHECKSPECS" WHERE "TUTORIAL_ID" = ?"#
        );
        let mut rs = exec_query_params(
            conn,
            &cc_sql,
            vec![HdbValue::STRING(tutorial_id.to_owned())],
        )
        .await?;
        let mut code_checks: Vec<StoredCodeCheck> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(step) = next_opt_i32(&mut iter).await? else {
                continue;
            };
            let goal = next_opt_string(&mut iter).await?.unwrap_or_default();
            let language = next_opt_string(&mut iter).await?;
            let hints_raw = next_opt_string(&mut iter).await?;
            let allow_upload = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let files_raw = next_opt_string(&mut iter).await?;
            let reference_solution = next_opt_string(&mut iter)
                .await?
                .filter(|s| !s.trim().is_empty() && s.trim() != STORED_SENTINEL);

            let hints = hints_raw
                .as_deref()
                .and_then(|h| decode_hints_value(Some(&Value::String(h.to_owned()))));
            let files = files_raw
                .as_deref()
                .map(|f| decode_files_value(Some(&Value::String(f.to_owned()))))
                .unwrap_or_default();

            code_checks.push(StoredCodeCheck {
                step_number: step,
                goal,
                language,
                hints,
                allow_upload: allow_upload || !files.is_empty(),
                files,
                reference_solution,
            });
        }
        drop(rs);
        code_checks.sort_by_key(|c| c.step_number);

        // 4. TutorialGradingContext
        let gc_sql = format!(
            r#"SELECT TOP 1 "CONTEXT" FROM "{P}_TUTORIALGRADINGCONTEXT" WHERE "TUTORIAL_ID" = ?"#
        );
        let mut rs = exec_query_params(
            conn,
            &gc_sql,
            vec![HdbValue::STRING(tutorial_id.to_owned())],
        )
        .await?;
        let grading_context = match rs.next_row().await? {
            Some(row) => next_opt_string(&mut row.into_iter())
                .await?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            None => None,
        };

        Ok(StoredRulesSnapshot {
            validations,
            code_checks,
            grading_context,
        })
    }

    async fn load_staged_rules_snapshot(
        conn: &PooledHana,
        lc_slug: &str,
    ) -> Result<StoredRulesSnapshot, SageDbError> {
        let sql = format!(
            r#"SELECT "ARTIFACTKIND", "PAYLOADJSON" FROM "{P}_STAGEDRULESVRANSWERS" WHERE "SLUG" = ?"#
        );
        let mut rs =
            exec_query_params(conn, &sql, vec![HdbValue::STRING(lc_slug.to_owned())]).await?;
        let mut rows: Vec<(String, String)> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let kind = next_opt_string(&mut iter).await?;
            let payload = next_opt_string(&mut iter).await?;
            if let (Some(k), Some(p)) = (kind, payload) {
                rows.push((k, p));
            }
        }
        Ok(decode_staged_rows_to_snapshot(&rows))
    }

    async fn load_sage_release_rows(
        conn: &PooledHana,
        include_notes: bool,
    ) -> Result<Vec<SageReleaseRecord>, SageDbError> {
        let sql = if include_notes {
            format!(
                r#"SELECT "VERSION", "TITLE", "RELEASENOTES", "ISLATEST", "ISREQUIRED", "PUBLISHEDAT", "FILENAME", "MIMETYPE", "BYTESIZE", "CONTENTHASH", "SOURCEURL", "HASASSET" FROM "{P}_SAGERELEASES" WHERE "HASASSET" = TRUE"#
            )
        } else {
            format!(
                r#"SELECT "VERSION", "TITLE", NULL, "ISLATEST", "ISREQUIRED", "PUBLISHEDAT", "FILENAME", "MIMETYPE", "BYTESIZE", "CONTENTHASH", "SOURCEURL", "HASASSET" FROM "{P}_SAGERELEASES" WHERE "HASASSET" = TRUE"#
            )
        };
        let mut rs = conn.connection().query(&sql).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(version) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let title = next_opt_string(&mut iter).await?;
            let release_notes = next_opt_string(&mut iter).await?.unwrap_or_default();
            let is_latest = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let is_required = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let published_at = next_opt_string(&mut iter).await?;
            let filename = next_opt_string(&mut iter).await?;
            let mime_type = next_opt_string(&mut iter).await?;
            let byte_size = next_opt_i64(&mut iter)
                .await?
                .and_then(|n| u64::try_from(n).ok());
            let content_hash = next_opt_string(&mut iter).await?;
            let source_url = next_opt_string(&mut iter).await?;
            let has_asset = next_opt_bool(&mut iter).await?.unwrap_or(false);
            out.push(SageReleaseRecord {
                version,
                title,
                release_notes,
                is_latest,
                is_required,
                published_at,
                filename,
                mime_type,
                byte_size,
                content_hash,
                source_url,
                has_asset,
            });
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
struct DbUserRow {
    id: String,
    _uuid: Option<String>,
    sap_id: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    display_name: Option<String>,
    github_login: Option<String>,
}

impl DbUserRow {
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

async fn decode_user_row(rs: &mut ResultSet) -> Result<Option<DbUserRow>, SageDbError> {
    let Some(row) = rs.next_row().await? else {
        return Ok(None);
    };
    let mut iter = row.into_iter();
    let Some(id) = next_opt_string(&mut iter).await? else {
        return Ok(None);
    };
    Ok(Some(DbUserRow {
        id,
        _uuid: next_opt_string(&mut iter).await?,
        sap_id: next_opt_string(&mut iter).await?,
        email: next_opt_string(&mut iter).await?,
        first_name: next_opt_string(&mut iter).await?,
        last_name: next_opt_string(&mut iter).await?,
        display_name: next_opt_string(&mut iter).await?,
        github_login: next_opt_string(&mut iter).await?,
    }))
}

async fn decode_publish_run_row(row: Row) -> Result<Option<RawPublishRunRow>, SageDbError> {
    let mut iter = row.into_iter();
    let Some(id) = next_opt_string(&mut iter).await? else {
        return Ok(None);
    };
    let github_run_id = next_opt_string(&mut iter).await?;
    let channel = next_opt_string(&mut iter)
        .await?
        .unwrap_or_else(|| "prod".to_owned());
    let status = next_opt_string(&mut iter)
        .await?
        .unwrap_or_else(|| "RUNNING".to_owned());
    let phase = next_opt_string(&mut iter).await?;
    let progress_pct = next_opt_i32(&mut iter).await?.unwrap_or(0);
    let trigger_source = next_opt_string(&mut iter).await?;
    let slugs_raw = next_opt_string(&mut iter).await?;
    let preview_urls_raw = next_opt_string(&mut iter).await?;
    let actor = next_opt_string(&mut iter).await?;
    let initiator = next_opt_string(&mut iter).await?;
    let source_repo = next_opt_string(&mut iter).await?;
    let pr_number = next_opt_i32(&mut iter).await?;
    let summary = next_opt_string(&mut iter).await?;
    let error_summary = next_opt_string(&mut iter).await?;
    let started_at = next_opt_string(&mut iter).await?;
    let completed_at = next_opt_string(&mut iter).await?;
    let last_heartbeat_at = next_opt_string(&mut iter).await?;
    let created_at = next_opt_string(&mut iter).await?;
    let modified_at = next_opt_string(&mut iter).await?;

    Ok(Some(RawPublishRunRow {
        id,
        github_run_id,
        channel,
        status,
        phase,
        progress_pct,
        trigger_source,
        slugs: parse_slug_list(slugs_raw.as_deref()),
        preview_url: parse_first_preview_url(preview_urls_raw.as_deref()),
        actor,
        initiator,
        source_repo,
        pr_number,
        summary,
        error_summary,
        started_at,
        completed_at,
        last_heartbeat_at,
        created_at,
        modified_at,
    }))
}

const PUBLISH_RUN_SELECT_COLS: &str = r#""ID", "GITHUBRUNID", "CHANNEL", "STATUS", "CURRENTPHASE", "PROGRESSPCT", "TRIGGERSOURCE", "SLUGS", "PREVIEWURLS", "ACTOR", "INITIATOR", "SOURCEREPO", "PRNUMBER", "SUMMARY", "ERRORSUMMARY", "STARTEDAT", "FINISHEDAT", "LASTHEARTBEATAT", "CREATEDAT", "MODIFIEDAT""#;

#[async_trait]
impl SageStore for HanaSageStore {
    async fn health_check(&self) -> Result<(), SageDbError> {
        let conn = self.pool.get().await?;
        if conn.ping().await {
            Ok(())
        } else {
            Err(SageDbError::Database(
                "HANA ping (SELECT 1 FROM DUMMY) failed".into(),
            ))
        }
    }

    async fn resolve_author_user(
        &self,
        issuer: &str,
        subject: &str,
        sap_id: &str,
        email: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<Option<ResolvedAuthor>, SageDbError> {
        let conn = self.pool.get().await?;

        if let Some(fp) = fingerprint.map(str::trim).filter(|fp| !fp.is_empty())
            && Self::has_erasure_decision(&conn, fp).await?
        {
            return Err(SageDbError::Forbidden(
                "principal has an active erasure decision".into(),
            ));
        }

        let mut found: Option<DbUserRow> = None;

        // Tier 1: (ISSUER, SUBJECT) in UserIdentities
        if !issuer.is_empty() && !subject.is_empty() {
            let link_sql = format!(
                r#"SELECT TOP 1 "USER_ID" FROM "{P}_USERIDENTITIES" WHERE "ISSUER" = ? AND "SUBJECT" = ?"#
            );
            let mut rs = exec_query_params(
                &conn,
                &link_sql,
                vec![
                    HdbValue::STRING(issuer.to_owned()),
                    HdbValue::STRING(subject.to_owned()),
                ],
            )
            .await?;
            let linked_uid = match rs.next_row().await? {
                Some(row) => next_opt_string(&mut row.into_iter()).await?,
                None => None,
            };
            drop(rs);
            if let Some(uid) = linked_uid {
                found = Self::load_active_user_by_id(&conn, &uid).await?;
            }
        }

        // Tier 2: canonical SAP ID in Users
        if found.is_none() && is_valid_sap_id(sap_id) {
            found = Self::load_active_user_by_sap_id(&conn, sap_id).await?;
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
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"SELECT m."TUTORIAL_ID", m."SLUG", m."TITLE", m."STATUS", m."PRIMARYTAG", m."REPOSITORYNAME", m."REVIEWEDDATE", m."NOTIFICATIONDATE", m."NOTIFICATIONNUMBER", m."BESTPRIORITY" FROM "{P}_MYTUTORIALSVIEW" m INNER JOIN "{P}_USERS" u ON u."UUID" = m."USERID" WHERE (u."ID" = ? OR u."UUID" = ?) AND u."ANONYMIZEDAT" IS NULL AND m."BESTPRIORITY" IN (1, 3, 4) ORDER BY m."SLUG" ASC"#
        );
        let mut rs = exec_query_params(
            &conn,
            &sql,
            vec![
                HdbValue::STRING(user_id.to_owned()),
                HdbValue::STRING(user_id.to_owned()),
            ],
        )
        .await?;

        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let slug = next_opt_string(&mut iter)
                .await?
                .unwrap_or_default()
                .to_ascii_lowercase();
            let title = next_opt_string(&mut iter).await?.unwrap_or_default();
            let status = next_opt_string(&mut iter).await?;
            let primary_tag = next_opt_string(&mut iter).await?;
            let repository_name = next_opt_string(&mut iter).await?;
            let reviewed_date = next_opt_string(&mut iter).await?;
            let notification_date = next_opt_string(&mut iter).await?;
            let notification_number = next_opt_i32(&mut iter).await?.unwrap_or(0);
            let best_priority = next_opt_i32(&mut iter).await?.unwrap_or(1);
            out.push(MyOwnedTutorialRow {
                id,
                slug,
                title,
                status,
                primary_tag,
                repository_name,
                reviewed_date,
                notification_date,
                notification_number,
                best_priority,
            });
        }
        Ok(out)
    }

    async fn list_tags(
        &self,
        top: Option<usize>,
        skip: Option<usize>,
    ) -> Result<Vec<TagRow>, SageDbError> {
        let conn = self.pool.get().await?;
        let offset = skip.unwrap_or(0);
        let sql = match (top, offset) {
            (Some(n), 0) => format!(
                r#"SELECT TOP {n} "ID", "NAME", "LABEL", "TITLEPATH", "SEMAPHOREID" FROM "{P}_TAGS" ORDER BY "NAME" ASC"#
            ),
            (Some(n), m) => format!(
                r#"SELECT "ID", "NAME", "LABEL", "TITLEPATH", "SEMAPHOREID" FROM "{P}_TAGS" ORDER BY "NAME" ASC LIMIT {n} OFFSET {m}"#
            ),
            (None, 0) => format!(
                r#"SELECT "ID", "NAME", "LABEL", "TITLEPATH", "SEMAPHOREID" FROM "{P}_TAGS" ORDER BY "NAME" ASC"#
            ),
            (None, m) => format!(
                r#"SELECT "ID", "NAME", "LABEL", "TITLEPATH", "SEMAPHOREID" FROM "{P}_TAGS" ORDER BY "NAME" ASC LIMIT 2147483647 OFFSET {m}"#
            ),
        };
        let mut rs = conn.connection().query(&sql).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            out.push(TagRow {
                id,
                name: next_opt_string(&mut iter).await?,
                label: next_opt_string(&mut iter).await?,
                title_path: next_opt_string(&mut iter).await?,
                semaphore_id: next_opt_string(&mut iter).await?,
            });
        }
        Ok(out)
    }

    async fn is_slug_available(&self, slug: &str) -> Result<bool, SageDbError> {
        let lc = slug.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return Err(SageDbError::BadRequest(
                "slug must be a non-empty string".into(),
            ));
        }
        let conn = self.pool.get().await?;
        let sql = format!(r#"SELECT TOP 1 "ID" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ?"#);
        let mut rs = exec_query_params(&conn, &sql, vec![HdbValue::STRING(lc)]).await?;
        Ok(rs.next_row().await?.is_none())
    }

    async fn review_tutorial(
        &self,
        user_id: &str,
        tutorial_id: &str,
    ) -> Result<ReviewTutorialResult, SageDbError> {
        let conn = self.pool.get().await?;
        if !Self::assert_ownership(&conn, user_id, tutorial_id).await? {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }

        let meta_sql =
            format!(r#"SELECT TOP 1 "ID" FROM "{P}_TUTORIALMETA" WHERE "TUTORIAL_ID" = ?"#);
        let mut rs = exec_query_params(
            &conn,
            &meta_sql,
            vec![HdbValue::STRING(tutorial_id.to_owned())],
        )
        .await?;
        let meta_id = match rs.next_row().await? {
            Some(row) => next_opt_string(&mut row.into_iter()).await?,
            None => None,
        };
        drop(rs);

        let Some(meta_id) = meta_id else {
            return Err(SageDbError::NotFound(format!(
                "TutorialMeta not found for tutorial: {tutorial_id}"
            )));
        };

        let now = Utc::now().to_rfc3339();
        let upd_sql = format!(
            r#"UPDATE "{P}_TUTORIALMETA" SET "REVIEWEDDATE" = CURRENT_UTCTIMESTAMP, "NOTIFICATIONNUMBER" = 0, "LASTNOTIFICATIONDATE" = NULL, "FIRSTNOTIFICATIONDATE" = NULL, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
        );
        exec_dml_params(&conn, &upd_sql, vec![HdbValue::STRING(meta_id)]).await?;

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
        let conn = self.pool.get().await?;
        if !Self::assert_ownership(&conn, user_id, tutorial_id).await? {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }

        let meta_sql = format!(
            r#"SELECT TOP 1 "ID", "NOTIFICATIONNUMBER" FROM "{P}_TUTORIALMETA" WHERE "TUTORIAL_ID" = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &meta_sql,
            vec![HdbValue::STRING(tutorial_id.to_owned())],
        )
        .await?;
        let meta = match rs.next_row().await? {
            Some(row) => {
                let mut iter = row.into_iter();
                let id = next_opt_string(&mut iter).await?;
                let num = next_opt_i32(&mut iter).await?.unwrap_or(0);
                id.map(|i| (i, num))
            }
            None => None,
        };
        drop(rs);

        let Some((meta_id, notification_number)) = meta else {
            return Err(SageDbError::NotFound(format!(
                "TutorialMeta not found for tutorial: {tutorial_id}"
            )));
        };

        let snooze_dt = Utc::now() + Duration::days(i64::from(days));
        let snooze_iso = snooze_dt.to_rfc3339();
        let snooze_hana = snooze_dt.format("%Y-%m-%d %H:%M:%S%.3f").to_string();

        let upd_sql = format!(
            r#"UPDATE "{P}_TUTORIALMETA" SET "LASTNOTIFICATIONDATE" = TO_TIMESTAMP(?), "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
        );
        exec_dml_params(
            &conn,
            &upd_sql,
            vec![HdbValue::STRING(snooze_hana), HdbValue::STRING(meta_id)],
        )
        .await?;

        Ok(SnoozeTutorialResult {
            notification_date: snooze_iso,
            notification_number,
        })
    }

    async fn load_naming_corpus(&self) -> Result<(Vec<NamingRule>, Vec<NamingEntry>), SageDbError> {
        let conn = self.pool.get().await?;

        // 1. Load NamingEntries (use TO_NVARCHAR for NCLOB array column FORMERLYKNOWNAS)
        let entry_sql = format!(
            r#"SELECT "ID", "REQUESTID", "SLUG", "CANONICALNAME", "STATUS", "NAMETYPE", "PRODUCTCATEGORY", "APPROVEDABBREVIATION", "DESCRIPTORS", "TRADEMARK", "DEFINITION", TO_NVARCHAR(SUBSTRING("FORMERLYKNOWNAS", 1, 4000)), "SHORTTOOLTIP", "PUBLICDOCSURL", "USAGEGUIDANCE", "USAGENOTES", "NAMINGHISTORY", "INCORRECTTERMSRAW", "BRANDURL", "PPMSNUMBER", "TRANSLATABLE", "TRANSLATIONNOTE", "ONPRICELIST", "FORBIDSAPPREFIX", "FORBIDABBREVIATION", "REQUIRESLOWERCASE", "ISINLOCALBUNDLE" FROM "{P}_NAMINGENTRIES""#
        );
        let mut rs = conn.connection().query(&entry_sql).await?;
        let mut entries: Vec<NamingEntry> = Vec::new();
        let mut entry_idx_by_id: HashMap<String, usize> = HashMap::new();

        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let request_id = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let canonical_name = next_opt_string(&mut iter).await?;
            let status = next_opt_string(&mut iter).await?;
            let name_type = next_opt_string(&mut iter).await?;
            let product_category = next_opt_string(&mut iter).await?;
            let approved_abbreviation = next_opt_string(&mut iter).await?;
            let descriptors = next_opt_string(&mut iter).await?;
            let trademark = next_opt_string(&mut iter).await?;
            let definition = next_opt_string(&mut iter).await?;
            let fka_raw = next_opt_string(&mut iter).await?;
            let short_tooltip = next_opt_string(&mut iter).await?;
            let public_docs_url = next_opt_string(&mut iter).await?;
            let usage_guidance = next_opt_string(&mut iter).await?;
            let usage_notes = next_opt_string(&mut iter).await?;
            let naming_history = next_opt_string(&mut iter).await?;
            let incorrect_terms_raw = next_opt_string(&mut iter).await?;
            let brand_url = next_opt_string(&mut iter).await?;
            let ppms_number = next_opt_string(&mut iter).await?;
            let translatable = next_opt_string(&mut iter).await?;
            let translation_note = next_opt_string(&mut iter).await?;
            let on_price_list = next_opt_bool(&mut iter).await?;
            let forbid_sap_prefix = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let forbid_abbreviation = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let requires_lowercase = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let is_in_local_bundle = next_opt_bool(&mut iter).await?.unwrap_or(false);

            if let Some(ref eid) = id {
                entry_idx_by_id.insert(eid.clone(), entries.len());
            }
            entries.push(NamingEntry {
                id,
                request_id,
                slug,
                canonical_name,
                status,
                name_type,
                product_category,
                approved_abbreviation,
                descriptors,
                trademark,
                definition,
                formerly_known_as: parse_json_string_array(fka_raw.as_deref()),
                short_tooltip,
                public_docs_url,
                usage_guidance,
                usage_notes,
                naming_history,
                incorrect_terms_raw,
                brand_url,
                ppms_number,
                translatable,
                translation_note,
                on_price_list,
                forbid_sap_prefix,
                forbid_abbreviation,
                requires_lowercase,
                is_in_local_bundle,
                mappings: Vec::new(),
            });
        }
        drop(rs);

        // 2. Load NamingTermMappings and join onto parent NamingEntries + flattened NamingRule list
        let map_sql = format!(
            r#"SELECT "ENTRY_ID", "TERM", "KIND", "REPLACEMENTTEXT", "FIRSTMENTIONTEXT", "CONFIDENCE", "CASESENSITIVE", "RULESUMMARY" FROM "{P}_NAMINGTERMMAPPINGS""#
        );
        let mut rs = conn.connection().query(&map_sql).await?;
        let mut rules: Vec<NamingRule> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let entry_id = next_opt_string(&mut iter).await?;
            let Some(term) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let kind = next_opt_string(&mut iter).await?.unwrap_or_default();
            let replacement_text = next_opt_string(&mut iter).await?;
            let first_mention_text = next_opt_string(&mut iter).await?;
            let confidence = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| "HIGH".to_owned());
            let case_sensitive = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let rule_summary = next_opt_string(&mut iter).await?;

            let (request_id, canonical_name, brand_url) = if let Some(eid) = entry_id.as_deref()
                && let Some(&idx) = entry_idx_by_id.get(eid)
            {
                let parent = &mut entries[idx];
                parent.mappings.push(NamingTermMappingItem {
                    term: term.clone(),
                    kind: kind.clone(),
                    replacement_text: replacement_text.clone(),
                    first_mention_text: first_mention_text.clone(),
                    confidence: confidence.clone(),
                    case_sensitive,
                    rule_summary: rule_summary.clone(),
                });
                (
                    parent.request_id.clone(),
                    parent.canonical_name.clone(),
                    parent.brand_url.clone(),
                )
            } else {
                (None, None, None)
            };

            rules.push(NamingRule {
                request_id,
                canonical_name,
                brand_url,
                term,
                kind,
                replacement_text,
                first_mention_text,
                confidence,
                case_sensitive,
                rule_summary,
            });
        }

        Ok((rules, entries))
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
        let conn = self.pool.get().await?;
        let Some(tut_id) = Self::find_tutorial_id_by_slug(&conn, &lc).await? else {
            return Err(SageDbError::NotFound(format!("Tutorial '{lc}' not found")));
        };
        if !Self::assert_ownership(&conn, user_id, &tut_id).await? {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }

        let live = Self::load_live_rules_snapshot(&conn, &tut_id).await?;
        let staged = Self::load_staged_rules_snapshot(&conn, &lc).await?;
        let result = ops_hydrate_rules_vr(rules_vr_content, &staged, Some(&live))?;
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
        let conn = self.pool.get().await?;
        let Some(tut_id) = Self::find_tutorial_id_by_slug(&conn, &lc).await? else {
            return Err(SageDbError::NotFound(format!("Tutorial '{lc}' not found")));
        };
        if !Self::assert_ownership(&conn, user_id, &tut_id).await? {
            return Err(SageDbError::Forbidden(
                "Not the owner of this tutorial".into(),
            ));
        }

        let live = Self::load_live_rules_snapshot(&conn, &tut_id).await?;
        let existing_staged = Self::load_staged_rules_snapshot(&conn, &lc).await?;
        let staged_res =
            sanitize_and_prepare_stage(rules_vr_content, &existing_staged, Some(&live))?;
        let rows_to_insert = build_staged_row_entries(&staged_res);

        // Atomically replace all staged rows for `lc` inside a single HANA transaction.
        conn.connection().set_auto_commit(false).await;
        let tx_result: Result<(), SageDbError> = async {
            let del_sql = format!(
                r#"DELETE FROM "{P}_STAGEDRULESVRANSWERS" WHERE "SLUG" = ? AND "ARTIFACTKIND" IN ('VALIDATION_RULE', 'VALIDATE_ANSWER_SPEC', 'CODECHECK_SPEC', 'GRADING_CONTEXT', 'STAGE_META')"#
            );
            exec_dml_params(&conn, &del_sql, vec![HdbValue::STRING(lc.clone())]).await?;

            let ins_sql = format!(
                r#"INSERT INTO "{P}_STAGEDRULESVRANSWERS" ("SLUG", "ARTIFACTKIND", "ITEMKEY", "STEPNUMBER", "PAYLOADJSON", "CREATEDAT", "MODIFIEDAT") VALUES (?, ?, ?, ?, ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            for entry in &rows_to_insert {
                let step_val = match entry.step_number {
                    Some(n) => HdbValue::INT(n),
                    None => HdbValue::NULL,
                };
                exec_dml_params(
                    &conn,
                    &ins_sql,
                    vec![
                        HdbValue::STRING(lc.clone()),
                        HdbValue::STRING(entry.artifact_kind.as_str().to_owned()),
                        HdbValue::STRING(entry.item_key.clone()),
                        step_val,
                        HdbValue::STRING(entry.payload_json.clone()),
                    ],
                )
                .await?;
            }
            Ok(())
        }
        .await;

        match tx_result {
            Ok(()) => {
                if let Err(err) = conn.connection().commit().await {
                    let _ = conn.connection().rollback().await;
                    conn.connection().set_auto_commit(true).await;
                    return Err(err.into());
                }
                conn.connection().set_auto_commit(true).await;
            }
            Err(err) => {
                let _ = conn.connection().rollback().await;
                conn.connection().set_auto_commit(true).await;
                return Err(err);
            }
        }

        Ok(SaveRulesVrResponse {
            sanitized_content: staged_res.sanitized_content,
            saved_validation_rules: staged_res.saved_validation_rules,
            saved_ai_specs: staged_res.saved_ai_specs,
            had_cleartext_answers: staged_res.had_cleartext_answers,
        })
    }

    async fn get_publish_monitor_runs(
        &self,
        user_id: &str,
        sap_id: &str,
        query: PublishMonitorQuery,
    ) -> Result<PublishMonitorRunsResponse, SageDbError> {
        let conn = self.pool.get().await?;
        let now = Utc::now();
        let day_ago_hana = (now - Duration::hours(24))
            .format("%Y-%m-%d %H:%M:%S%.3f")
            .to_string();

        // 1. Caller ownership + identity tokens for "My Jobs" matching
        let mut owned_slugs: HashSet<String> = HashSet::new();
        let owned_sql = format!(
            r#"SELECT m."SLUG" FROM "{P}_MYTUTORIALSVIEW" m INNER JOIN "{P}_USERS" u ON u."UUID" = m."USERID" WHERE (u."ID" = ? OR u."UUID" = ?) AND u."ANONYMIZEDAT" IS NULL AND m."BESTPRIORITY" IN (1, 3, 4)"#
        );
        if let Ok(mut rs) = exec_query_params(
            &conn,
            &owned_sql,
            vec![
                HdbValue::STRING(user_id.to_owned()),
                HdbValue::STRING(user_id.to_owned()),
            ],
        )
        .await
        {
            while let Ok(Some(row)) = rs.next_row().await {
                if let Ok(Some(sl)) = next_opt_string(&mut row.into_iter()).await {
                    let lc = sl.trim().to_ascii_lowercase();
                    if !lc.is_empty() {
                        owned_slugs.insert(lc);
                    }
                }
            }
        }

        let mut identity_tokens: HashSet<String> = HashSet::new();
        insert_identity_token(&mut identity_tokens, Some(user_id));
        insert_identity_token(&mut identity_tokens, Some(sap_id));
        if let Ok(Some(u)) = Self::load_active_user_by_id(&conn, user_id).await {
            insert_identity_token(&mut identity_tokens, u.email.as_deref());
            insert_identity_token(&mut identity_tokens, u.sap_id.as_deref());
            insert_identity_token(&mut identity_tokens, u.github_login.as_deref());
            insert_identity_token(&mut identity_tokens, u.computed_display_name().as_deref());
        }

        // 2. KPI query across all channels (active or started within 24h)
        let kpi_sql = format!(
            r#"SELECT {PUBLISH_RUN_SELECT_COLS} FROM "{P}_CONTENTPUBLISHRUNS" WHERE "STATUS" IN ('QUEUED', 'RUNNING') OR "STARTEDAT" >= TO_TIMESTAMP(?)"#
        );
        let mut rs =
            exec_query_params(&conn, &kpi_sql, vec![HdbValue::STRING(day_ago_hana)]).await?;
        let mut kpi_rows = Vec::new();
        while let Some(row) = rs.next_row().await? {
            if let Some(r) = decode_publish_run_row(row).await? {
                kpi_rows.push(r);
            }
        }
        drop(rs);

        // 3. Recent runs list query (optionally channel-filtered)
        let norm_channel = query
            .channel
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "qa" | "dev" | "prod"));
        let fetch_cap = if query.scope.trim().eq_ignore_ascii_case("mine")
            || query
                .search
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || query.slug.as_deref().is_some_and(|s| !s.trim().is_empty())
        {
            250
        } else {
            query.limit.clamp(50, 100)
        };

        let mut rs = if let Some(ref ch) = norm_channel {
            let list_sql = format!(
                r#"SELECT TOP {fetch_cap} {PUBLISH_RUN_SELECT_COLS} FROM "{P}_CONTENTPUBLISHRUNS" WHERE "CHANNEL" = ? ORDER BY "STARTEDAT" DESC, "CREATEDAT" DESC"#
            );
            exec_query_params(&conn, &list_sql, vec![HdbValue::STRING(ch.clone())]).await?
        } else {
            let list_sql = format!(
                r#"SELECT TOP {fetch_cap} {PUBLISH_RUN_SELECT_COLS} FROM "{P}_CONTENTPUBLISHRUNS" ORDER BY "STARTEDAT" DESC, "CREATEDAT" DESC"#
            );
            conn.connection().query(&list_sql).await?
        };

        let mut list_rows = Vec::new();
        while let Some(row) = rs.next_row().await? {
            if let Some(r) = decode_publish_run_row(row).await? {
                list_rows.push(r);
            }
        }

        Ok(shape_publish_monitor_response(
            &kpi_rows,
            &list_rows,
            &owned_slugs,
            &identity_tokens,
            &query,
            now,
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
        let conn = self.pool.get().await?;

        let by_id_sql = format!(
            r#"SELECT TOP 1 {PUBLISH_RUN_SELECT_COLS} FROM "{P}_CONTENTPUBLISHRUNS" WHERE "ID" = ?"#
        );
        let mut rs =
            exec_query_params(&conn, &by_id_sql, vec![HdbValue::STRING(key.to_owned())]).await?;
        let mut run = match rs.next_row().await? {
            Some(row) => decode_publish_run_row(row).await?,
            None => None,
        };
        drop(rs);

        if run.is_none() {
            let by_gh_sql = format!(
                r#"SELECT TOP 1 {PUBLISH_RUN_SELECT_COLS} FROM "{P}_CONTENTPUBLISHRUNS" WHERE "GITHUBRUNID" = ?"#
            );
            let mut rs =
                exec_query_params(&conn, &by_gh_sql, vec![HdbValue::STRING(key.to_owned())])
                    .await?;
            run = match rs.next_row().await? {
                Some(row) => decode_publish_run_row(row).await?,
                None => None,
            };
        }

        let Some(run) = run else {
            return Err(SageDbError::NotFound(format!(
                "Publish run '{key}' not found"
            )));
        };

        let log_sql = format!(
            r#"SELECT TOP {MAX_DETAIL_LOGS} "ID", "SEQ", "TIMESTAMP", "PHASE", "LEVEL", "SLUG", "MESSAGE", "DETAILS" FROM "{P}_CONTENTPUBLISHRUNLOGS" WHERE "RUN_ID" = ? ORDER BY "TIMESTAMP" ASC, "SEQ" ASC"#
        );
        let mut rs =
            exec_query_params(&conn, &log_sql, vec![HdbValue::STRING(run.id.clone())]).await?;
        let mut logs = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            logs.push(PublishMonitorLogEntry {
                id,
                seq: next_opt_i32(&mut iter).await?.unwrap_or(0),
                timestamp: next_opt_string(&mut iter).await?,
                phase: next_opt_string(&mut iter).await?,
                level: next_opt_string(&mut iter)
                    .await?
                    .unwrap_or_else(|| "INFO".to_owned()),
                slug: next_opt_string(&mut iter).await?,
                message: next_opt_string(&mut iter).await?.unwrap_or_default(),
                details: next_opt_string(&mut iter).await?,
            });
        }

        Ok(PublishMonitorRunDetail {
            run: raw_run_to_dto(&run),
            logs,
        })
    }

    async fn get_min_required_sage_version(&self) -> Result<Option<String>, SageDbError> {
        let conn = self.pool.get().await?;
        let rows = Self::load_sage_release_rows(&conn, false).await?;
        Ok(compute_min_required_sage_version(&rows))
    }

    async fn get_sage_version_info(
        &self,
        current_version: Option<&str>,
    ) -> Result<SageVersionResponse, SageDbError> {
        let conn = self.pool.get().await?;
        let rows = Self::load_sage_release_rows(&conn, true).await?;
        Ok(evaluate_sage_version(&rows, current_version))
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

        let conn = self.pool.get().await?;
        let rows = Self::load_sage_release_rows(&conn, false).await?;
        let release = if raw.eq_ignore_ascii_case("latest") {
            select_effective_latest_release(&rows)
        } else {
            let norm = try_normalize_sage_version(raw).unwrap_or_else(|| raw.to_owned());
            rows.into_iter().find(|r| {
                r.has_asset
                    && try_normalize_sage_version(&r.version).as_deref() == Some(norm.as_str())
            })
        }
        .ok_or_else(|| SageDbError::NotFound(format!("SAGE release '{raw}' not found")))?;

        let source_url = release
            .source_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SageDbError::NotFound(format!(
                    "SAGE release '{}' has no sourceUrl",
                    release.version
                ))
            })?;

        // 1. Metadata lookup in TutorialAssets
        let asset_sql = format!(
            r#"SELECT TOP 1 "ID", "MIMETYPE", "FILENAME" FROM "{P}_TUTORIALASSETS" WHERE "SOURCEURL" = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &asset_sql,
            vec![HdbValue::STRING(source_url.to_owned())],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Err(SageDbError::NotFound(format!(
                "SAGE release asset metadata not found for '{}'",
                release.version
            )));
        };
        let mut iter = row.into_iter();
        let asset_id = next_opt_string(&mut iter)
            .await?
            .ok_or_else(|| SageDbError::NotFound("SAGE release asset ID missing".into()))?;
        let asset_mime = next_opt_string(&mut iter).await?;
        let asset_filename = next_opt_string(&mut iter).await?;
        drop(rs);

        // 2. Dedicated single-column BLOB read from TutorialAssets.content
        let blob_sql = format!(
            r#"SELECT TOP 1 "CONTENT" FROM "{P}_TUTORIALASSETS_CONTENT" WHERE "UP__ID" = ?"#
        );
        let mut rs =
            exec_query_params(&conn, &blob_sql, vec![HdbValue::STRING(asset_id.clone())]).await?;
        let db_bytes = match rs.next_row().await? {
            Some(row) => match row.into_iter().next() {
                Some(val) => hdb_value_to_opt_blob(val).await?,
                None => None,
            },
            None => None,
        }
        .filter(|b| !b.is_empty());
        drop(rs);

        let bytes = match db_bytes {
            Some(b) => b,
            None => {
                // Production @cap-js/attachments stores binaries in S3 Object Store
                // and records the S3 object key in TutorialAssets_content.URL.
                let url_sql = format!(
                    r#"SELECT TOP 1 "URL" FROM "{P}_TUTORIALASSETS_CONTENT" WHERE "UP__ID" = ?"#
                );
                let mut rs =
                    exec_query_params(&conn, &url_sql, vec![HdbValue::STRING(asset_id)]).await?;
                let s3_key = match rs.next_row().await? {
                    Some(row) => {
                        let mut iter = row.into_iter();
                        next_opt_string(&mut iter).await?
                    }
                    None => None,
                }
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
                drop(rs);

                match (s3_key, self.object_store.as_ref()) {
                    (Some(key), Some(s3)) => s3.get_object(&key).await?,
                    _ => {
                        return Err(SageDbError::NotFound(format!(
                            "SAGE release binary not found for '{}'",
                            release.version
                        )));
                    }
                }
            }
        };

        let filename = asset_filename
            .or(release.filename)
            .filter(|f| !f.trim().is_empty())
            .unwrap_or_else(|| format!("sage-tutorial-extension-{}.vsix", release.version));
        let content_type = asset_mime
            .or(release.mime_type)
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
        let conn = self.pool.get().await?;

        // 1. Try mutable ContentCurrent first (Option B).
        let cur_sql = format!(
            r#"SELECT TOP 1 "CONTENT" FROM "{P}_CONTENTCURRENT" WHERE "SLUG" = '__shell__'"#
        );
        let blob = if let Ok(mut rs) = exec_query_params(&conn, &cur_sql, vec![]).await {
            match rs.next_row().await? {
                Some(row) => match row.into_iter().next() {
                    Some(val) => hdb_value_to_opt_blob(val).await?,
                    None => None,
                },
                None => None,
            }
        } else {
            None
        };

        // 2. Fall back to active ContentManifest -> ContentFiles.
        let blob = match blob {
            Some(b) => Some(b),
            None => {
                let ver_sql = format!(
                    r#"SELECT TOP 1 "VERSION" FROM "{P}_CONTENTMANIFEST" WHERE "STATUS" = 'ACTIVE' ORDER BY "VERSION" DESC"#
                );
                let mut rs = exec_query_params(&conn, &ver_sql, vec![]).await?;
                let active_ver = match rs.next_row().await? {
                    Some(row) => next_opt_i32(&mut row.into_iter()).await?,
                    None => None,
                };
                drop(rs);
                if let Some(ver) = active_ver {
                    let cf_sql = format!(
                        r#"SELECT TOP 1 "CONTENT" FROM "{P}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" = '__shell__'"#
                    );
                    let mut rs =
                        exec_query_params(&conn, &cf_sql, vec![HdbValue::INT(ver)]).await?;
                    match rs.next_row().await? {
                        Some(row) => match row.into_iter().next() {
                            Some(val) => hdb_value_to_opt_blob(val).await?,
                            None => None,
                        },
                        None => None,
                    }
                } else {
                    None
                }
            }
        };

        let Some(gz_bytes) = blob else {
            return Ok(None);
        };

        let mut decoder = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut html = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut html).map_err(|e| {
            SageDbError::Database(format!("failed to gunzip active __shell__ BLOB: {e}"))
        })?;
        Ok(Some(html))
    }
}

// ---------------------------------------------------------------------------
// Low-level HANA query & row-decoding helpers
// ---------------------------------------------------------------------------

fn response_affected_rows(resp: HdbResponse) -> usize {
    let mut total = 0usize;
    for ret_val in resp {
        if let HdbReturnValue::AffectedRows(counts) = ret_val {
            total += counts.into_iter().sum::<usize>();
        }
    }
    total
}

async fn exec_query_params(
    conn: &PooledHana,
    sql: &str,
    params: Vec<HdbValue<'_>>,
) -> Result<ResultSet, SageDbError> {
    let mut stmt = conn.connection().prepare(sql).await?;
    let resp = stmt.execute_row(params).await?;
    Ok(resp.into_result_set()?)
}

async fn exec_dml_params(
    conn: &PooledHana,
    sql: &str,
    params: Vec<HdbValue<'_>>,
) -> Result<usize, SageDbError> {
    let mut stmt = conn.connection().prepare(sql).await?;
    let resp = stmt.execute_row(params).await?;
    Ok(response_affected_rows(resp))
}

async fn next_opt_string(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<String>, SageDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_string(v).await,
        None => Ok(None),
    }
}

async fn next_opt_i32(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<i32>, SageDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_i32(v).await,
        None => Ok(None),
    }
}

async fn next_opt_i64(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<i64>, SageDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_i64(v).await,
        None => Ok(None),
    }
}

async fn next_opt_bool(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<bool>, SageDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_bool(v).await,
        None => Ok(None),
    }
}

async fn hdb_value_to_opt_string(val: HdbValue<'_>) -> Result<Option<String>, SageDbError> {
    match val {
        HdbValue::NULL => Ok(None),
        HdbValue::STRING(s) => Ok(Some(s)),
        HdbValue::STR(s) => Ok(Some(s.to_owned())),
        HdbValue::DBSTRING(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        HdbValue::ASYNC_CLOB(clob) => Ok(Some(clob.into_string().await?)),
        HdbValue::ASYNC_NCLOB(nclob) => Ok(Some(nclob.into_string().await?)),
        HdbValue::LONGDATE(ld) => Ok(Some(format_hana_longdate(&format!("{ld}")))),
        other => Ok(Some(format!("{other}"))),
    }
}

/// Normalize HANA `LONGDATE` display (`YYYY-MM-DDTHH:MM:SS.mmm0000`) to ISO-8601 UTC (`...mmmZ`).
fn format_hana_longdate(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.ends_with('Z') {
        return trimmed.to_owned();
    }
    if let Some((prefix, frac)) = trimmed.split_once('.') {
        let ms: String = frac.chars().take(3).collect();
        if ms.len() == 3 {
            return format!("{prefix}.{ms}Z");
        }
        let cleaned = frac.trim_end_matches('0');
        if cleaned.is_empty() {
            return format!("{prefix}Z");
        }
        return format!("{prefix}.{cleaned}Z");
    }
    if trimmed.contains('T') {
        format!("{trimmed}Z")
    } else {
        trimmed.to_owned()
    }
}

async fn hdb_value_to_opt_blob(val: HdbValue<'_>) -> Result<Option<Vec<u8>>, SageDbError> {
    let bytes = match val {
        HdbValue::NULL => return Ok(None),
        HdbValue::ASYNC_BLOB(blob) => blob.into_bytes().await?,
        HdbValue::BINARY(bytes) | HdbValue::DBSTRING(bytes) => bytes,
        HdbValue::STRING(s) => s.into_bytes(),
        HdbValue::STR(s) => s.as_bytes().to_vec(),
        HdbValue::ASYNC_CLOB(clob) => clob.into_string().await?.into_bytes(),
        HdbValue::ASYNC_NCLOB(nclob) => nclob.into_string().await?.into_bytes(),
        other => {
            return Err(SageDbError::Database(format!(
                "unexpected HANA BLOB column type: {other:?}"
            )));
        }
    };
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

async fn hdb_value_to_opt_i64(val: HdbValue<'_>) -> Result<Option<i64>, SageDbError> {
    match val {
        HdbValue::NULL => Ok(None),
        HdbValue::TINYINT(n) => Ok(Some(i64::from(n))),
        HdbValue::SMALLINT(n) => Ok(Some(i64::from(n))),
        HdbValue::INT(n) => Ok(Some(i64::from(n))),
        HdbValue::BIGINT(n) => Ok(Some(n)),
        other => {
            let s = hdb_value_to_opt_string(other).await?.unwrap_or_default();
            s.trim()
                .parse::<i64>()
                .map(Some)
                .map_err(|e| SageDbError::Database(format!("invalid integer {s:?}: {e}")))
        }
    }
}

async fn hdb_value_to_opt_i32(val: HdbValue<'_>) -> Result<Option<i32>, SageDbError> {
    match hdb_value_to_opt_i64(val).await? {
        Some(n) => i32::try_from(n)
            .map(Some)
            .map_err(|e| SageDbError::Database(format!("i32 overflow for {n}: {e}"))),
        None => Ok(None),
    }
}

async fn hdb_value_to_opt_bool(val: HdbValue<'_>) -> Result<Option<bool>, SageDbError> {
    match val {
        HdbValue::NULL => Ok(None),
        HdbValue::BOOLEAN(b) => Ok(Some(b)),
        HdbValue::TINYINT(n) => Ok(Some(n != 0)),
        HdbValue::SMALLINT(n) => Ok(Some(n != 0)),
        HdbValue::INT(n) => Ok(Some(n != 0)),
        HdbValue::BIGINT(n) => Ok(Some(n != 0)),
        other => {
            let s = hdb_value_to_opt_string(other)
                .await?
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            Ok(Some(matches!(s.as_str(), "true" | "1" | "t" | "yes")))
        }
    }
}
