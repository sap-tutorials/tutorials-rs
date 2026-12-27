//! Production SAP HANA [`HanaPublishStore`] wrapping [`sap_hdbhelper_pool::HanaPool`].
//!
//! Uses pure-async `hdbconnect_async` prepared statements, set-based `MERGE INTO` upserts,
//! zero-copy in-HANA `carryForward` (`INSERT...SELECT`) and Option B dual-write
//! (`UPSERT...SELECT`), verbatim `BULK_RECOMPUTE_MERGE_SQL`, and atomic transaction flip
//! (`set_auto_commit(false)` / `commit()` / `rollback()`).

use crate::error::PublishDbError;
use crate::models::{
    AppendBatchInput, AppendBatchOutput, BeginSessionInput, BeginSessionOutput, CommitSessionInput,
    CommitSessionOutput, PriorManifestTokens, PublishConfig, PublishMonitorRunInput,
    RepoCatalogEntry, RevertRecord, SeoFeedRows, SeoSlugRow, SeoTutorialRow, TutorialMetadataInput,
    build_preview_urls_json, is_contribution_repo,
};
use crate::sql::{
    BLOB_BATCH_SIZE, CONCEPT_DIGEST_PROBES, LOCK_NAME, RawLiveTag, SQL_CHUNK_SIZE,
    build_body_texts_merge_sql, build_branch_specs_merge_sql,
    build_bulk_progress_recompute_sql_chunks, build_bump_cache_generation_sql,
    build_carry_forward_sql, build_concept_digest_probe_sql, build_dual_write_current_sql,
    build_dual_write_history_sql, build_qa_tutorials_merge_sql, build_topic_slug_map,
    build_tutorials_merge_sql, compute_digest_from_probe_results, detect_reverts_from_history,
    discovery_category_label, extract_github_login_from_profile, gunzip_bytes,
    help_doc_source_label, placeholders, title_path_to_md_format, validated_table_prefix,
};
use crate::store::PublishStore;
use async_trait::async_trait;
use chrono::{Duration, Utc};
use sap_hdbhelper_pool::hdbconnect_async::{HdbResponse, HdbReturnValue, HdbValue, ResultSet, Row};
use sap_hdbhelper_pool::{HanaPool, PooledHana};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tutorials_catalog_html::{
    ApiDocRef, BlogPostRef, ChannelDetailInput, ChannelTopicItem, CommunityEventRef, ConceptInput,
    ConceptRef, ConceptTutorialRef, DiscoveryMissionRef, HelpDocRef, LearningJourneyRef,
    PriorHashEntry, SampleRef, TopicConceptItem, TopicDetailInput, TopicRelatedChannel,
    TopicRelatedTag, TopicTutorialItem, VideoRef,
};
use tutorials_shell::{ParsedShell, SHELL_SLUG, parse_shell, sha256_hex, shell_hash};
use uuid::Uuid;

/// Maximum rows per `MERGE INTO ... DUMMY UNION ALL` statement (keeps SQL packet size compact).
const MERGE_CHUNK_SIZE: usize = 100;

/// Per-topic tutorial list cap matching `packages/core/topics-query.js`.
const MAX_TOPIC_TUTORIALS: usize = 60;
/// Per-topic concept list cap matching `packages/core/topics-query.js`.
const MAX_TOPIC_CONCEPTS: usize = 24;
/// Per-topic related tags cap matching `packages/core/topics-query.js`.
const MAX_TOPIC_RELATED_TAGS: usize = 24;
/// Per-topic related channels cap matching `packages/core/topics-query.js`.
const MAX_TOPIC_RELATED_CHANNELS: usize = 5;

/// Per-concept external resource list cap (blog posts, missions, videos, api docs, samples, help docs).
const MAX_CONCEPT_EXTERNAL_ITEMS: usize = 8;
/// Per-concept community event cap (`published-concepts-query.js` Phase 4.8).
const MAX_CONCEPT_EVENTS: usize = 5;

static CACHE_GEN_SEQ: AtomicU64 = AtomicU64::new(0);

/// SAP HANA implementation of [`PublishStore`] backed by [`sap_hdbhelper_pool::HanaPool`].
#[derive(Clone)]
pub struct HanaPublishStore {
    pool: HanaPool,
    config: PublishConfig,
}

impl HanaPublishStore {
    /// Wrap a [`HanaPool`] and [`PublishConfig`].
    #[must_use]
    pub fn new(pool: HanaPool, config: PublishConfig) -> Self {
        Self { pool, config }
    }

    /// Borrow the underlying [`HanaPool`].
    #[must_use]
    pub fn pool(&self) -> &HanaPool {
        &self.pool
    }

    fn prefix(&self) -> Result<String, PublishDbError> {
        validated_table_prefix(&self.config.namespace)
    }

    async fn acquire_job_lock(
        &self,
        conn: &PooledHana,
        p: &str,
        session_id: &str,
        ttl_secs: i64,
    ) -> Result<bool, PublishDbError> {
        let ttl_i32 = i32::try_from(ttl_secs).unwrap_or(i32::MAX);
        let insert_sql = format!(
            r#"INSERT INTO "{p}_JOBLOCKS" ("JOBNAME", "LOCKEDBY", "LOCKEDAT", "EXPIRESAT") VALUES (?, ?, CURRENT_UTCTIMESTAMP, ADD_SECONDS(CURRENT_UTCTIMESTAMP, ?))"#
        );
        let insert_res = exec_dml_params(
            conn,
            &insert_sql,
            vec![
                HdbValue::STRING(LOCK_NAME.to_owned()),
                HdbValue::STRING(session_id.to_owned()),
                HdbValue::INT(ttl_i32),
            ],
        )
        .await;
        if insert_res.is_ok() {
            return Ok(true);
        }

        // Row already exists — attempt to take over an expired lock.
        let update_sql = format!(
            r#"UPDATE "{p}_JOBLOCKS" SET "LOCKEDBY" = ?, "LOCKEDAT" = CURRENT_UTCTIMESTAMP, "EXPIRESAT" = ADD_SECONDS(CURRENT_UTCTIMESTAMP, ?) WHERE "JOBNAME" = ? AND "EXPIRESAT" < CURRENT_UTCTIMESTAMP"#
        );
        let affected = exec_dml_params(
            conn,
            &update_sql,
            vec![
                HdbValue::STRING(session_id.to_owned()),
                HdbValue::INT(ttl_i32),
                HdbValue::STRING(LOCK_NAME.to_owned()),
            ],
        )
        .await?;
        if affected == 0 {
            return Ok(false);
        }

        // Verify ownership to guard against concurrent UPDATE race.
        let verify_sql = format!(r#"SELECT "LOCKEDBY" FROM "{p}_JOBLOCKS" WHERE "JOBNAME" = ?"#);
        let mut rs = exec_query_params(
            conn,
            &verify_sql,
            vec![HdbValue::STRING(LOCK_NAME.to_owned())],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(false);
        };
        let mut vals = row.into_iter();
        let owner = match vals.next() {
            Some(v) => hdb_value_to_opt_string(v).await?,
            None => None,
        };
        Ok(owner.as_deref() == Some(session_id))
    }

    async fn release_job_lock(&self, conn: &PooledHana, p: &str, session_id: &str) {
        let sql = format!(r#"DELETE FROM "{p}_JOBLOCKS" WHERE "JOBNAME" = ? AND "LOCKEDBY" = ?"#);
        if let Err(err) = exec_dml_params(
            conn,
            &sql,
            vec![
                HdbValue::STRING(LOCK_NAME.to_owned()),
                HdbValue::STRING(session_id.to_owned()),
            ],
        )
        .await
        {
            tracing::warn!(session_id, error = %err, "failed to release content-publish lock");
        }
    }

    async fn get_active_version(
        &self,
        conn: &PooledHana,
        p: &str,
    ) -> Result<Option<i32>, PublishDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "VERSION" FROM "{p}_CONTENTMANIFEST" WHERE "STATUS" = 'ACTIVE' ORDER BY "VERSION" DESC"#
        );
        let mut rs = conn.connection().query(&sql).await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(None);
        };
        let Some(val) = row.into_iter().next() else {
            return Ok(None);
        };
        hdb_value_to_opt_i32(val).await
    }

    async fn fetch_shell_blob(
        &self,
        conn: &PooledHana,
        p: &str,
        active_version: i32,
    ) -> Result<Option<Vec<u8>>, PublishDbError> {
        if self.config.delta_read {
            let cur_sql =
                format!(r#"SELECT TOP 1 "CONTENT" FROM "{p}_CONTENTCURRENT" WHERE "SLUG" = ?"#);
            if let Ok(mut rs) = exec_query_params(
                conn,
                &cur_sql,
                vec![HdbValue::STRING(SHELL_SLUG.to_owned())],
            )
            .await
                && let Some(row) = rs.next_row().await?
                && let Some(val) = row.into_iter().next()
                && let Some(bytes) = hdb_value_to_opt_blob(val).await?
            {
                return Ok(Some(bytes));
            }
        }

        let files_sql = format!(
            r#"SELECT TOP 1 "CONTENT" FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" = ?"#
        );
        let mut rs = exec_query_params(
            conn,
            &files_sql,
            vec![
                HdbValue::INT(active_version),
                HdbValue::STRING(SHELL_SLUG.to_owned()),
            ],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(None);
        };
        let Some(val) = row.into_iter().next() else {
            return Ok(None);
        };
        hdb_value_to_opt_blob(val).await
    }

    async fn next_sequence_value(
        conn: &PooledHana,
        entity_upper: &str,
    ) -> Result<i32, PublishDbError> {
        let sql =
            format!(r#"SELECT "COM_SAP_DEVELOPERS_IMS_{entity_upper}_SEQ".NEXTVAL FROM DUMMY"#);
        let mut rs = conn.connection().query(&sql).await?;
        let Some(row) = rs.next_row().await? else {
            return Err(PublishDbError::Database(format!(
                "sequence {entity_upper} returned no row"
            )));
        };
        let Some(val) = row.into_iter().next() else {
            return Err(PublishDbError::Database(format!(
                "sequence {entity_upper} returned empty row"
            )));
        };
        hdb_value_to_opt_i32(val).await?.ok_or_else(|| {
            PublishDbError::Database(format!("sequence {entity_upper} returned NULL"))
        })
    }

    async fn upsert_metadata_public(
        &self,
        conn: &PooledHana,
        p: &str,
        metadata: &[TutorialMetadataInput],
    ) -> Result<Vec<String>, PublishDbError> {
        if metadata.is_empty() {
            return Ok(Vec::new());
        }

        // Normalize slugs to lowercase and deduplicate keeping last entry per slug.
        let mut deduped_map: HashMap<String, &TutorialMetadataInput> =
            HashMap::with_capacity(metadata.len());
        let mut ordered_slugs: Vec<String> = Vec::with_capacity(metadata.len());
        for m in metadata {
            let lslug = m.slug.to_lowercase();
            if !deduped_map.contains_key(&lslug) {
                ordered_slugs.push(lslug.clone());
            }
            deduped_map.insert(lslug, m);
        }

        // Phase 1: Batch LOWER(slug) lookup for existing tutorial IDs & legacyIds.
        let mut existing_by_slug: HashMap<String, (String, Option<i32>)> = HashMap::new();
        for chunk in ordered_slugs.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT "ID", LOWER("SLUG"), "LEGACYID" FROM "{p}_TUTORIALS" WHERE LOWER("SLUG") IN ({ph})"#
            );
            let params: Vec<HdbValue<'_>> =
                chunk.iter().map(|s| HdbValue::STRING(s.clone())).collect();
            let mut rs = exec_query_params(conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let id = next_opt_string(&mut iter).await?;
                let lslug = next_opt_string(&mut iter).await?;
                let legacy_id = next_opt_i32(&mut iter).await?;
                if let (Some(id), Some(lslug)) = (id, lslug) {
                    existing_by_slug.insert(lslug, (id, legacy_id));
                }
            }
        }

        // Phase 2: Prepare rows and allocate sequence legacyIds only where needed (new or NULL).
        struct PreparedTutorial<'a> {
            id: String,
            slug: String,
            legacy_id: Option<i32>,
            meta: &'a TutorialMetadataInput,
        }

        let mut prepared: Vec<PreparedTutorial<'_>> = Vec::with_capacity(ordered_slugs.len());
        for lslug in &ordered_slugs {
            let meta = deduped_map[lslug];
            let (id, legacy_id) = match existing_by_slug.get(lslug) {
                Some((existing_id, Some(_))) => (existing_id.clone(), None),
                Some((existing_id, None)) => {
                    let seq = Self::next_sequence_value(conn, "TUTORIALS").await?;
                    (existing_id.clone(), Some(seq))
                }
                None => {
                    let seq = Self::next_sequence_value(conn, "TUTORIALS").await?;
                    (Uuid::new_v4().to_string(), Some(seq))
                }
            };
            prepared.push(PreparedTutorial {
                id,
                slug: lslug.clone(),
                legacy_id,
                meta,
            });
        }

        // Set-based MERGE INTO Tutorials in chunks of MERGE_CHUNK_SIZE.
        for chunk in prepared.chunks(MERGE_CHUNK_SIZE) {
            let sql = build_tutorials_merge_sql(&self.config.namespace, chunk.len());
            let mut params: Vec<HdbValue<'_>> = Vec::with_capacity(chunk.len() * 12);
            for item in chunk {
                let step_count = item.meta.step_count.or(if item.meta.steps.is_empty() {
                    None
                } else {
                    Some(item.meta.steps.len() as i32)
                });
                params.push(HdbValue::STRING(item.id.clone()));
                params.push(HdbValue::STRING(item.slug.clone()));
                params.push(HdbValue::STRING(item.meta.title.clone()));
                params.push(opt_str_val(item.meta.description.as_deref()));
                params.push(opt_i32_val(item.meta.time_to_complete));
                params.push(opt_str_val(item.meta.experience_tag.as_deref()));
                params.push(opt_str_val(item.meta.primary_tag.as_deref()));
                params.push(opt_i32_val(step_count));
                params.push(opt_str_val(item.meta.optional_steps.as_deref()));
                params.push(opt_str_val(item.meta.visibility.as_deref()));
                params.push(opt_str_val(item.meta.status.as_deref()));
                params.push(opt_i32_val(item.legacy_id));
            }
            exec_dml_params(conn, &sql, params).await?;
        }

        let all_tutorial_ids: Vec<String> = prepared.iter().map(|t| t.id.clone()).collect();

        // Phase 3: Batch upsert Steps for all tutorials that supply steps.
        let mut existing_steps: HashMap<(String, i32), (String, Option<i32>)> = HashMap::new();
        for chunk in all_tutorial_ids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT "ID", "TUTORIAL_ID", "STEPORDER", "LEGACYID" FROM "{p}_STEPS" WHERE "TUTORIAL_ID" IN ({ph})"#
            );
            let params: Vec<HdbValue<'_>> = chunk
                .iter()
                .map(|id| HdbValue::STRING(id.clone()))
                .collect();
            let mut rs = exec_query_params(conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let id = next_opt_string(&mut iter).await?;
                let tut_id = next_opt_string(&mut iter).await?;
                let order = next_opt_i32(&mut iter).await?;
                let legacy_id = next_opt_i32(&mut iter).await?;
                if let (Some(id), Some(tut_id), Some(order)) = (id, tut_id, order) {
                    existing_steps.insert((tut_id, order), (id, legacy_id));
                }
            }
        }

        let mut step_inserts: Vec<(String, String, i32, String, i32)> = Vec::new();
        let mut tutorials_with_steps: Vec<String> = Vec::new();
        for item in &prepared {
            if item.meta.steps.is_empty() {
                continue;
            }
            tutorials_with_steps.push(item.id.clone());
            for step in &item.meta.steps {
                if let Some((step_id, existing_legacy)) =
                    existing_steps.get(&(item.id.clone(), step.step_number))
                {
                    if existing_legacy.is_none() {
                        let seq = Self::next_sequence_value(conn, "STEPS").await?;
                        let sql = format!(
                            r#"UPDATE "{p}_STEPS" SET "TITLE" = ?, "STATUS" = 'ACTIVE', "LEGACYID" = ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
                        );
                        let _ = exec_dml_params(
                            conn,
                            &sql,
                            vec![
                                HdbValue::STRING(step.title.clone()),
                                HdbValue::INT(seq),
                                HdbValue::STRING(step_id.clone()),
                            ],
                        )
                        .await;
                    } else {
                        let sql = format!(
                            r#"UPDATE "{p}_STEPS" SET "TITLE" = ?, "STATUS" = 'ACTIVE', "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
                        );
                        let _ = exec_dml_params(
                            conn,
                            &sql,
                            vec![
                                HdbValue::STRING(step.title.clone()),
                                HdbValue::STRING(step_id.clone()),
                            ],
                        )
                        .await;
                    }
                } else {
                    let seq = Self::next_sequence_value(conn, "STEPS").await?;
                    step_inserts.push((
                        Uuid::new_v4().to_string(),
                        item.id.clone(),
                        step.step_number,
                        step.title.clone(),
                        seq,
                    ));
                }
            }
        }

        if !step_inserts.is_empty() {
            let insert_sql = format!(
                r#"INSERT INTO "{p}_STEPS" ("ID", "TUTORIAL_ID", "STEPORDER", "TITLE", "STATUS", "LEGACYID", "CREATEDAT", "MODIFIEDAT") VALUES (?, ?, ?, ?, 'ACTIVE', ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            for chunk in step_inserts.chunks(BLOB_BATCH_SIZE) {
                let mut stmt = conn.connection().prepare(&insert_sql).await?;
                for (id, tut_id, step_order, title, legacy_id) in chunk {
                    stmt.add_row_to_batch(vec![
                        HdbValue::STRING(id.clone()),
                        HdbValue::STRING(tut_id.clone()),
                        HdbValue::INT(*step_order),
                        HdbValue::STRING(title.clone()),
                        HdbValue::INT(*legacy_id),
                    ])?;
                }
                if let Err(err) = stmt.execute_batch().await {
                    tracing::warn!(error = %err, "Steps batch INSERT failed (continuing)");
                }
            }
        }

        // Phase 4: Auto-init TutorialMeta rows for new tutorials (never stamping ownerEmail from committers, #862).
        let mut existing_meta: HashSet<String> = HashSet::new();
        for chunk in all_tutorial_ids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT "TUTORIAL_ID" FROM "{p}_TUTORIALMETA" WHERE "TUTORIAL_ID" IN ({ph})"#
            );
            let params: Vec<HdbValue<'_>> = chunk
                .iter()
                .map(|id| HdbValue::STRING(id.clone()))
                .collect();
            let mut rs = exec_query_params(conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                if let Some(val) = row.into_iter().next()
                    && let Some(tid) = hdb_value_to_opt_string(val).await?
                {
                    existing_meta.insert(tid);
                }
            }
        }

        let mut meta_inserts: Vec<(String, String, i32)> = Vec::new();
        for item in &prepared {
            if !existing_meta.contains(&item.id) {
                let seq = Self::next_sequence_value(conn, "TUTORIALMETA").await?;
                meta_inserts.push((Uuid::new_v4().to_string(), item.id.clone(), seq));
            }
        }
        if !meta_inserts.is_empty() {
            let sql = format!(
                r#"INSERT INTO "{p}_TUTORIALMETA" ("ID", "TUTORIAL_ID", "MONITOREDSTATUS", "NOTIFICATIONNUMBER", "LEGACYID", "CREATEDAT", "MODIFIEDAT") VALUES (?, ?, 'ACTIVE', 0, ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            for chunk in meta_inserts.chunks(BLOB_BATCH_SIZE) {
                let mut stmt = conn.connection().prepare(&sql).await?;
                for (id, tut_id, legacy_id) in chunk {
                    stmt.add_row_to_batch(vec![
                        HdbValue::STRING(id.clone()),
                        HdbValue::STRING(tut_id.clone()),
                        HdbValue::INT(*legacy_id),
                    ])?;
                }
                if let Err(err) = stmt.execute_batch().await {
                    tracing::warn!(error = %err, "TutorialMeta batch INSERT failed (continuing)");
                }
            }
        }

        // Phase 5: Bulk set-based progress recompute for tutorials with steps (#382 Phase E).
        for merge_sql in
            build_bulk_progress_recompute_sql_chunks(&tutorials_with_steps, SQL_CHUNK_SIZE)
        {
            if let Err(err) = conn.connection().exec(&merge_sql).await {
                tracing::warn!(error = %err, "bulk progress recompute MERGE failed (continuing)");
            }
        }

        // Phase 6: Best-effort authorship FK & TutorialMeta.owner/ownerEmail linking.
        let id_by_slug: HashMap<String, String> = prepared
            .iter()
            .map(|t| (t.slug.clone(), t.id.clone()))
            .collect();
        if let Err(err) = self
            .link_tutorial_authorship(conn, p, metadata, &id_by_slug)
            .await
        {
            tracing::warn!(error = %err, "link_tutorial_authorship failed (best-effort; skipping)");
        }

        // Phase 7: Best-effort TutorialVariables replacement (#2811).
        if let Err(err) = self
            .upsert_tutorial_variables(conn, p, metadata, &id_by_slug)
            .await
        {
            tracing::warn!(error = %err, "upsert_tutorial_variables failed (best-effort; skipping)");
        }

        Ok(all_tutorial_ids)
    }

    async fn upsert_metadata_qa(
        &self,
        conn: &PooledHana,
        metadata: &[TutorialMetadataInput],
    ) -> Result<(), PublishDbError> {
        if metadata.is_empty() {
            return Ok(());
        }
        for chunk in metadata.chunks(MERGE_CHUNK_SIZE) {
            let sql = build_qa_tutorials_merge_sql(&self.config.namespace, chunk.len());
            let mut params: Vec<HdbValue<'_>> = Vec::with_capacity(chunk.len() * 5);
            for item in chunk {
                params.push(HdbValue::STRING(Uuid::new_v4().to_string()));
                params.push(HdbValue::STRING(item.slug.to_lowercase()));
                params.push(HdbValue::STRING(item.title.clone()));
                params.push(opt_str_val(item.visibility.as_deref()));
                params.push(opt_str_val(item.status.as_deref()));
            }
            exec_dml_params(conn, &sql, params).await?;
        }
        Ok(())
    }

    async fn link_tutorial_authorship(
        &self,
        conn: &PooledHana,
        p: &str,
        metadata: &[TutorialMetadataInput],
        id_by_slug: &HashMap<String, String>,
    ) -> Result<(), PublishDbError> {
        let mut login_to_user: HashMap<String, String> = HashMap::new();
        let mut user_to_email: HashMap<String, String> = HashMap::new();

        let users_sql = format!(
            r#"SELECT "ID", "EMAIL", LOWER(TRIM("GITHUBLOGIN")) FROM "{p}_USERS" WHERE ("EMAIL" IS NOT NULL AND LENGTH(TRIM("EMAIL")) > 0) OR ("GITHUBLOGIN" IS NOT NULL AND LENGTH(TRIM("GITHUBLOGIN")) > 0)"#
        );
        let mut rs = conn.connection().query(&users_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let raw_email = next_opt_string(&mut iter).await?;
            let login = next_opt_string(&mut iter).await?;
            if let Some(uid) = id {
                if let Some(email) = raw_email
                    && !email.trim().is_empty()
                {
                    user_to_email.entry(uid.clone()).or_insert(email);
                }
                if let Some(l) = login
                    && !l.is_empty()
                {
                    login_to_user.entry(l).or_insert(uid);
                }
            }
        }

        for meta in metadata {
            let lslug = meta.slug.to_lowercase();
            let Some(tutorial_id) = id_by_slug.get(&lslug) else {
                continue;
            };

            if let Some(profile) = meta.author_profile.as_deref()
                && let Some(login) = extract_github_login_from_profile(profile)
                && let Some(author_uid) = login_to_user.get(&login.to_lowercase())
            {
                let upd_tut =
                    format!(r#"UPDATE "{p}_TUTORIALS" SET "AUTHOR_ID" = ? WHERE "ID" = ?"#);
                let _ = exec_dml_params(
                    conn,
                    &upd_tut,
                    vec![
                        HdbValue::STRING(author_uid.clone()),
                        HdbValue::STRING(tutorial_id.clone()),
                    ],
                )
                .await;

                if let Some(author_email) = user_to_email.get(author_uid) {
                    let upd_email = format!(
                        r#"UPDATE "{p}_TUTORIALMETA" SET "OWNEREMAIL" = ? WHERE "TUTORIAL_ID" = ? AND "OWNEREMAIL" IS NULL"#
                    );
                    let _ = exec_dml_params(
                        conn,
                        &upd_email,
                        vec![
                            HdbValue::STRING(author_email.clone()),
                            HdbValue::STRING(tutorial_id.clone()),
                        ],
                    )
                    .await;
                }
            }

            if let Some(author_name) = meta.author_name.as_deref()
                && !author_name.trim().is_empty()
            {
                let upd_owner =
                    format!(r#"UPDATE "{p}_TUTORIALMETA" SET "OWNER" = ? WHERE "TUTORIAL_ID" = ?"#);
                let _ = exec_dml_params(
                    conn,
                    &upd_owner,
                    vec![
                        HdbValue::STRING(author_name.trim().to_owned()),
                        HdbValue::STRING(tutorial_id.clone()),
                    ],
                )
                .await;
            }
        }
        Ok(())
    }

    async fn upsert_tutorial_variables(
        &self,
        conn: &PooledHana,
        p: &str,
        metadata: &[TutorialMetadataInput],
        id_by_slug: &HashMap<String, String>,
    ) -> Result<(), PublishDbError> {
        let del_sql = format!(r#"DELETE FROM "{p}_TUTORIALVARIABLES" WHERE "TUTORIAL_ID" = ?"#);
        let ins_sql = format!(
            r#"INSERT INTO "{p}_TUTORIALVARIABLES" ("ID", "TUTORIAL_ID", "VARNAME", "VARLABEL", "VARTYPE", "MAXLENGTH", "ISREQUIRED", "PLACEHOLDER", "DEFAULTFROM", "DEFAULTPATTERN", "CONFIGJSON", "SORTORDER") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#
        );

        for meta in metadata {
            let Some(serde_json::Value::Array(vars)) = &meta.variables else {
                continue;
            };
            let lslug = meta.slug.to_lowercase();
            let Some(tutorial_id) = id_by_slug.get(&lslug) else {
                continue;
            };

            let _ = exec_dml_params(conn, &del_sql, vec![HdbValue::STRING(tutorial_id.clone())])
                .await?;

            if vars.is_empty() {
                continue;
            }

            for chunk_start in (0..vars.len()).step_by(BLOB_BATCH_SIZE) {
                let end = (chunk_start + BLOB_BATCH_SIZE).min(vars.len());
                let mut stmt = conn.connection().prepare(&ins_sql).await?;
                for (offset, v) in vars[chunk_start..end].iter().enumerate() {
                    let sort_order = (chunk_start + offset) as i32;
                    let var_name: String = v
                        .get("name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(100)
                        .collect();
                    let var_label: String = v
                        .get("label")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(255)
                        .collect();
                    let var_type: String = v
                        .get("type")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(20)
                        .collect();
                    let max_len = v
                        .get("maxLength")
                        .and_then(|x| x.as_i64())
                        .map(|n| n as i32);
                    let is_req = v.get("required").and_then(|x| x.as_bool());
                    let placeholder: Option<String> = v
                        .get("placeholder")
                        .and_then(|x| x.as_str())
                        .map(|s| s.chars().take(255).collect());
                    let default_from: Option<String> = v
                        .get("default")
                        .and_then(|d| d.get("from"))
                        .and_then(|x| x.as_str())
                        .map(|s| s.chars().take(50).collect());
                    let default_pattern: Option<String> = v
                        .get("default")
                        .and_then(|d| d.get("pattern"))
                        .and_then(|x| x.as_str())
                        .map(|s| s.chars().take(500).collect());
                    let config_json = serde_json::to_string(v).unwrap_or_else(|_| "{}".to_owned());

                    stmt.add_row_to_batch(vec![
                        HdbValue::STRING(Uuid::new_v4().to_string()),
                        HdbValue::STRING(tutorial_id.clone()),
                        HdbValue::STRING(var_name),
                        HdbValue::STRING(var_label),
                        HdbValue::STRING(var_type),
                        opt_i32_val(max_len),
                        opt_bool_val(is_req),
                        opt_str_val(placeholder.as_deref()),
                        opt_str_val(default_from.as_deref()),
                        opt_str_val(default_pattern.as_deref()),
                        HdbValue::STRING(config_json),
                        HdbValue::INT(sort_order),
                    ])?;
                }
                stmt.execute_batch().await?;
            }
        }
        Ok(())
    }

    async fn recompute_progress_for_version(
        &self,
        conn: &PooledHana,
        p: &str,
        new_version: i32,
        slugs: &[String],
    ) -> Result<(), PublishDbError> {
        if !self.config.is_public_namespace() || slugs.is_empty() {
            return Ok(());
        }
        let lower_slugs: Vec<String> = slugs.iter().map(|s| s.to_lowercase()).collect();
        let mut tutorial_ids: Vec<String> = Vec::new();
        for chunk in lower_slugs.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(r#"SELECT "ID" FROM "{p}_TUTORIALS" WHERE LOWER("SLUG") IN ({ph})"#);
            let params: Vec<HdbValue<'_>> =
                chunk.iter().map(|s| HdbValue::STRING(s.clone())).collect();
            let mut rs = exec_query_params(conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                if let Some(val) = row.into_iter().next()
                    && let Some(id) = hdb_value_to_opt_string(val).await?
                    && !id.is_empty()
                {
                    tutorial_ids.push(id);
                }
            }
        }
        for merge_sql in build_bulk_progress_recompute_sql_chunks(&tutorial_ids, SQL_CHUNK_SIZE) {
            if let Err(err) = conn.connection().exec(&merge_sql).await {
                tracing::warn!(
                    version = new_version,
                    error = %err,
                    "commit progress recompute MERGE failed (continuing)"
                );
            }
        }
        Ok(())
    }

    async fn bump_cache_generation(&self, conn: &PooledHana) {
        let seq = CACHE_GEN_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let token = format!(
            "{}-{}-{seq}",
            Utc::now().timestamp_millis(),
            std::process::id()
        );
        if let Err(err) = exec_dml_params(
            conn,
            build_bump_cache_generation_sql(),
            vec![HdbValue::STRING(token)],
        )
        .await
        {
            tracing::warn!(error = %err, "content-cache-generation bump failed (fail-open)");
        }
    }

    async fn load_live_tags_raw(
        &self,
        conn: &PooledHana,
        p: &str,
    ) -> Result<
        (
            Vec<crate::sql::LiveTopicTag>,
            HashMap<String, (String, Option<String>)>,
            HashMap<String, HashSet<String>>,
            Vec<(String, String)>,
        ),
        PublishDbError,
    > {
        // Tags: ID -> (titlePath, label, semaphoreId)
        let mut tag_by_id: HashMap<String, (String, Option<String>)> = HashMap::new();
        let mut tag_meta_by_path: HashMap<String, (String, Option<String>)> = HashMap::new();
        let tags_sql =
            format!(r#"SELECT "ID", "TITLEPATH", "LABEL", "SEMAPHOREID" FROM "{p}_TAGS""#);
        let mut rs = conn.connection().query(&tags_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let title_path = next_opt_string(&mut iter).await?;
            let label = next_opt_string(&mut iter).await?;
            let sem_id = next_opt_string(&mut iter).await?;
            if let (Some(id), Some(tp)) = (id, title_path)
                && !tp.is_empty()
            {
                tag_meta_by_path.insert(tp.clone(), (id.clone(), sem_id));
                tag_by_id.insert(id, (tp, label));
            }
        }

        // TutorialTags: tag_ID -> Set(tutorial_ID)
        let mut tuts_by_tag: HashMap<String, HashSet<String>> = HashMap::new();
        let tt_sql = format!(r#"SELECT "TUTORIAL_ID", "TAG_ID" FROM "{p}_TUTORIALTAGS""#);
        let mut rs = conn.connection().query(&tt_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let tut_id = next_opt_string(&mut iter).await?;
            let tag_id = next_opt_string(&mut iter).await?;
            if let (Some(tut_id), Some(tag_id)) = (tut_id, tag_id)
                && tag_by_id.contains_key(&tag_id)
            {
                tuts_by_tag.entry(tag_id).or_default().insert(tut_id);
            }
        }

        // TutorialConceptLinks (predicate='teaches')
        let mut teaches: Vec<(String, String)> = Vec::new();
        let mut concepts_by_tut: HashMap<String, HashSet<String>> = HashMap::new();
        let tcl_sql = format!(
            r#"SELECT "TUTORIAL_ID", "CONCEPT_ID" FROM "{p}_TUTORIALCONCEPTLINKS" WHERE "PREDICATE" = 'teaches' AND "CONCEPT_ID" IS NOT NULL"#
        );
        let mut rs = conn.connection().query(&tcl_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let tut_id = next_opt_string(&mut iter).await?;
            let concept_id = next_opt_string(&mut iter).await?;
            if let (Some(tut_id), Some(concept_id)) = (tut_id, concept_id) {
                concepts_by_tut
                    .entry(tut_id.clone())
                    .or_default()
                    .insert(concept_id.clone());
                teaches.push((tut_id, concept_id));
            }
        }

        let mut raw_tags = Vec::with_capacity(tuts_by_tag.len());
        for (tag_id, tut_set) in &tuts_by_tag {
            let Some((title_path, label)) = tag_by_id.get(tag_id) else {
                continue;
            };
            let mut concept_set: HashSet<&str> = HashSet::new();
            for tut_id in tut_set {
                if let Some(cs) = concepts_by_tut.get(tut_id) {
                    for c in cs {
                        concept_set.insert(c.as_str());
                    }
                }
            }
            raw_tags.push(RawLiveTag {
                title_path: title_path.clone(),
                label: label.clone(),
                tutorial_count: tut_set.len(),
                concept_count: concept_set.len(),
            });
        }

        let live = build_topic_slug_map(raw_tags);
        Ok((live, tag_meta_by_path, tuts_by_tag, teaches))
    }
}

#[async_trait]
impl PublishStore for HanaPublishStore {
    fn config(&self) -> &PublishConfig {
        &self.config
    }

    async fn begin_session(
        &self,
        input: BeginSessionInput,
    ) -> Result<BeginSessionOutput, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;
        let session_id = Uuid::new_v4().to_string();
        let ttl_secs = self.config.lock_ttl_secs.max(1);

        if !self
            .acquire_job_lock(&conn, &p, &session_id, ttl_secs)
            .await?
        {
            return Err(PublishDbError::LockConflict(
                "Another publish in progress".to_owned(),
            ));
        }

        let result: Result<BeginSessionOutput, PublishDbError> = async {
            let max_sql = format!(r#"SELECT MAX("VERSION") FROM "{p}_CONTENTMANIFEST""#);
            let mut rs = conn.connection().query(&max_sql).await?;
            let max_ver = match rs.next_row().await? {
                Some(row) => match row.into_iter().next() {
                    Some(v) => hdb_value_to_opt_i32(v).await?.unwrap_or(0),
                    None => 0,
                },
                None => 0,
            };
            let version = max_ver + 1;

            let trigger: String = if input.trigger.is_empty() {
                "unknown".to_owned()
            } else {
                input.trigger.chars().take(500).collect()
            };
            let initiator: String = if input.initiator.is_empty() {
                "publish-script".to_owned()
            } else {
                input.initiator.chars().take(255).collect()
            };
            let hugo_version: Option<String> = input
                .hugo_version
                .map(|s| s.chars().take(20).collect());

            let ins_sql = format!(
                r#"INSERT INTO "{p}_CONTENTMANIFEST" ("VERSION", "STATUS", "SESSIONID", "TRIGGER", "INITIATOR", "FILECOUNT", "TOTALSIZEBYTES", "CHANGEDSLUGS", "HUGOVERSION", "LASTAPPENDAT", "APPENDMSTOTAL", "CREATEDAT", "MODIFIEDAT") VALUES (?, 'PUBLISHING', ?, ?, ?, 0, 0, '[]', ?, CURRENT_UTCTIMESTAMP, 0, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            exec_dml_params(
                &conn,
                &ins_sql,
                vec![
                    HdbValue::INT(version),
                    HdbValue::STRING(session_id.clone()),
                    HdbValue::STRING(trigger.clone()),
                    HdbValue::STRING(initiator.clone()),
                    opt_str_val(hugo_version.as_deref()),
                ],
            )
            .await?;

            // Best-effort PipelineLog RUNNING row (sessionId = PipelineLog.ID).
            let meta_json = serde_json::json!({
                "trigger": trigger,
                "hugoVersion": hugo_version,
                "expectedSlugCount": input.expected_slug_count,
                "version": version,
                "namespace": self.config.namespace,
            })
            .to_string();
            let log_sql = format!(
                r#"INSERT INTO "{p}_PIPELINELOG" ("ID", "PIPELINETYPE", "STATUS", "STARTEDAT", "INITIATOR", "METADATA", "CREATEDAT", "MODIFIEDAT") VALUES (?, 'CONTENT_PUBLISH', 'RUNNING', CURRENT_UTCTIMESTAMP, ?, ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            if let Err(err) = exec_dml_params(
                &conn,
                &log_sql,
                vec![
                    HdbValue::STRING(session_id.clone()),
                    HdbValue::STRING(initiator),
                    HdbValue::STRING(meta_json),
                ],
            )
            .await
            {
                tracing::warn!(error = %err, "PipelineLog start insert failed (non-fatal)");
            }

            let expires_at = (Utc::now() + Duration::seconds(ttl_secs)).to_rfc3339();
            Ok(BeginSessionOutput {
                session_id: session_id.clone(),
                version,
                expected_slug_count: input.expected_slug_count,
                expires_at,
            })
        }
        .await;

        if result.is_err() {
            self.release_job_lock(&conn, &p, &session_id).await;
        }
        result
    }

    async fn append_batch(
        &self,
        input: AppendBatchInput,
    ) -> Result<AppendBatchOutput, PublishDbError> {
        let started = Instant::now();
        let p = self.prefix()?;
        let conn = self.pool.get().await?;

        // Verify active PUBLISHING session.
        let find_sql = format!(
            r#"SELECT TOP 1 "VERSION", "FIRSTAPPENDAT" FROM "{p}_CONTENTMANIFEST" WHERE "SESSIONID" = ? AND "STATUS" = 'PUBLISHING'"#
        );
        let mut rs = exec_query_params(
            &conn,
            &find_sql,
            vec![HdbValue::STRING(input.session_id.clone())],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Err(PublishDbError::SessionNotFound(format!(
                "No PUBLISHING session for sessionId {}",
                input.session_id
            )));
        };
        let mut iter = row.into_iter();
        let version = next_opt_i32(&mut iter).await?.ok_or_else(|| {
            PublishDbError::Database("ContentManifest.VERSION was NULL".to_owned())
        })?;
        let has_first_append = next_opt_string(&mut iter).await?.is_some();
        drop(rs);

        // Public-namespace -Contribution guard.
        let is_public = self.config.is_public_namespace();
        let mut blocked_set: HashSet<String> = HashSet::new();
        let mut blocked_contribution_slugs: Vec<String> = Vec::new();
        let mut source_repos_by_slug: HashMap<&str, &str> = HashMap::new();

        for file in &input.files {
            if file.slug.trim().is_empty() {
                return Err(PublishDbError::BadInput(
                    "file slug must not be empty".into(),
                ));
            }
            if let Some(repo) = file.source_repo.as_deref() {
                source_repos_by_slug.insert(file.slug.as_str(), repo);
                if is_public && is_contribution_repo(repo) && blocked_set.insert(file.slug.clone())
                {
                    tracing::warn!(
                        slug = %file.slug,
                        repo = %repo,
                        "BLOCKED -Contribution slug from public namespace"
                    );
                    blocked_contribution_slugs.push(file.slug.clone());
                }
            }
        }
        if is_public {
            for meta in &input.metadata {
                if let Some(repo) = source_repos_by_slug.get(meta.slug.as_str())
                    && is_contribution_repo(repo)
                    && blocked_set.insert(meta.slug.clone())
                {
                    blocked_contribution_slugs.push(meta.slug.clone());
                }
            }
            for slug in input.body_texts.keys().chain(input.branch_specs.keys()) {
                if let Some(repo) = source_repos_by_slug.get(slug.as_str())
                    && is_contribution_repo(repo)
                    && blocked_set.insert(slug.clone())
                {
                    blocked_contribution_slugs.push(slug.clone());
                }
            }
        }

        // Gunzip + hash HTML & optional source markdown.
        struct PreparedFileRow {
            slug: String,
            content: Vec<u8>,
            content_hash: String,
            body_hash: Option<String>,
            size_bytes: i32,
            compressed_bytes: i32,
            source_content: Option<Vec<u8>>,
            source_hash: Option<String>,
            source_commit: Option<String>,
            source_repo: Option<String>,
        }

        let mut file_rows: Vec<PreparedFileRow> = Vec::with_capacity(input.files.len());
        let mut written_slugs: Vec<String> = Vec::with_capacity(input.files.len());
        let mut total_size_bytes: u64 = 0;
        let mut batch_hasher = Sha256::new();

        for file in input.files {
            if blocked_set.contains(&file.slug) {
                continue;
            }
            let decompressed = gunzip_bytes(&file.gzipped_html)?;
            let content_hash = sha256_hex(&decompressed);
            batch_hasher.update(file.slug.as_bytes());
            batch_hasher.update(content_hash.as_bytes());

            let (source_content, source_hash) = match file.gzipped_source {
                Some(src_gz) => {
                    let src_raw = gunzip_bytes(&src_gz)?;
                    let src_hash = sha256_hex(&src_raw);
                    (Some(src_gz), Some(src_hash))
                }
                None => (None, None),
            };

            let size_bytes = decompressed.len() as i32;
            let compressed_bytes = file.gzipped_html.len() as i32;
            total_size_bytes += decompressed.len() as u64;
            written_slugs.push(file.slug.clone());

            file_rows.push(PreparedFileRow {
                slug: file.slug,
                content: file.gzipped_html,
                content_hash,
                body_hash: file.body_hash,
                size_bytes,
                compressed_bytes,
                source_content,
                source_hash,
                source_commit: file.source_commit,
                source_repo: file.source_repo,
            });
        }

        // Idempotent DELETE-before-INSERT in 500-slug chunks, then 50-row BLOB batch INSERTs.
        if !file_rows.is_empty() {
            for chunk in written_slugs.chunks(SQL_CHUNK_SIZE) {
                let ph = placeholders(chunk.len());
                let del_sql = format!(
                    r#"DELETE FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" IN ({ph})"#
                );
                let mut params = Vec::with_capacity(chunk.len() + 1);
                params.push(HdbValue::INT(version));
                for slug in chunk {
                    params.push(HdbValue::STRING(slug.clone()));
                }
                exec_dml_params(&conn, &del_sql, params).await?;
            }

            let ins_sql = format!(
                r#"INSERT INTO "{p}_CONTENTFILES" ("SLUG", "VERSION", "CONTENT", "CONTENTHASH", "BODYHASH", "SIZEBYTES", "COMPRESSEDBYTES", "MIMETYPE", "SOURCECONTENT", "SOURCEHASH", "SOURCECOMMIT", "SOURCEREPO", "CREATEDAT", "MODIFIEDAT") VALUES (?, ?, ?, ?, ?, ?, ?, 'text/html', ?, ?, ?, ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            for chunk in file_rows.chunks(BLOB_BATCH_SIZE) {
                let mut stmt = conn.connection().prepare(&ins_sql).await?;
                for row in chunk {
                    stmt.add_row_to_batch(vec![
                        HdbValue::STRING(row.slug.clone()),
                        HdbValue::INT(version),
                        HdbValue::BINARY(row.content.clone()),
                        HdbValue::STRING(row.content_hash.clone()),
                        opt_str_val(row.body_hash.as_deref()),
                        HdbValue::INT(row.size_bytes),
                        HdbValue::INT(row.compressed_bytes),
                        opt_blob_val(row.source_content.as_deref()),
                        opt_str_val(row.source_hash.as_deref()),
                        opt_str_val(row.source_commit.as_deref()),
                        opt_str_val(row.source_repo.as_deref()),
                    ])?;
                }
                stmt.execute_batch().await?;
            }
        }

        // Metadata upsert (public full schema vs QA minimal schema).
        let allowed_metadata: Vec<TutorialMetadataInput> = input
            .metadata
            .into_iter()
            .filter(|m| !blocked_set.contains(&m.slug))
            .collect();
        if !allowed_metadata.is_empty() {
            if is_public {
                self.upsert_metadata_public(&conn, &p, &allowed_metadata)
                    .await?;
            } else {
                self.upsert_metadata_qa(&conn, &allowed_metadata).await?;
            }
        }

        // Set-based MERGE INTO TutorialBodyText.
        let allowed_body_texts: Vec<(String, String)> = input
            .body_texts
            .into_iter()
            .filter(|(s, _)| !blocked_set.contains(s))
            .collect();
        for chunk in allowed_body_texts.chunks(MERGE_CHUNK_SIZE) {
            let sql = build_body_texts_merge_sql(&self.config.namespace, chunk.len());
            let mut params = Vec::with_capacity(chunk.len() * 2);
            for (slug, text) in chunk {
                params.push(HdbValue::STRING(slug.clone()));
                params.push(HdbValue::STRING(text.clone()));
            }
            if let Err(err) = exec_dml_params(&conn, &sql, params).await {
                tracing::warn!(error = %err, "TutorialBodyText MERGE failed (continuing)");
            }
        }

        // Set-based MERGE INTO BranchSpecs.
        let allowed_branch_specs: Vec<(String, String, String)> = input
            .branch_specs
            .into_iter()
            .filter(|(s, v)| !blocked_set.contains(s) && v.is_object())
            .map(|(slug, spec)| {
                let bp = spec
                    .get("branchPoints")
                    .cloned()
                    .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
                let sp = spec
                    .get("skipPoints")
                    .cloned()
                    .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
                (
                    slug,
                    serde_json::to_string(&bp).unwrap_or_else(|_| "[]".to_owned()),
                    serde_json::to_string(&sp).unwrap_or_else(|_| "[]".to_owned()),
                )
            })
            .collect();
        for chunk in allowed_branch_specs.chunks(MERGE_CHUNK_SIZE) {
            let sql = build_branch_specs_merge_sql(&self.config.namespace, chunk.len());
            let mut params = Vec::with_capacity(chunk.len() * 3);
            for (slug, bp, sp) in chunk {
                params.push(HdbValue::STRING(slug.clone()));
                params.push(HdbValue::STRING(bp.clone()));
                params.push(HdbValue::STRING(sp.clone()));
            }
            if let Err(err) = exec_dml_params(&conn, &sql, params).await {
                tracing::warn!(error = %err, "BranchSpecs MERGE failed (continuing)");
            }
        }

        // Update ContentManifest append timestamps & running timing tally (#805, #1667).
        let append_ms = started.elapsed().as_millis() as i32;
        let timing_sql = if has_first_append {
            format!(
                r#"UPDATE "{p}_CONTENTMANIFEST" SET "LASTAPPENDAT" = CURRENT_UTCTIMESTAMP, "APPENDMSTOTAL" = COALESCE("APPENDMSTOTAL", 0) + ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "SESSIONID" = ?"#
            )
        } else {
            format!(
                r#"UPDATE "{p}_CONTENTMANIFEST" SET "LASTAPPENDAT" = CURRENT_UTCTIMESTAMP, "FIRSTAPPENDAT" = CURRENT_UTCTIMESTAMP, "APPENDMSTOTAL" = COALESCE("APPENDMSTOTAL", 0) + ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "SESSIONID" = ?"#
            )
        };
        if let Err(err) = exec_dml_params(
            &conn,
            &timing_sql,
            vec![
                HdbValue::INT(append_ms),
                HdbValue::STRING(input.session_id.clone()),
            ],
        )
        .await
        {
            tracing::warn!(error = %err, "ContentManifest timing update failed (non-fatal)");
        }

        let digest = batch_hasher.finalize();
        let mut batch_hash = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut batch_hash, "{b:02x}");
        }

        Ok(AppendBatchOutput {
            slugs_accepted: written_slugs.len(),
            written_slugs,
            blocked_contribution_slugs,
            total_size_bytes,
            batch_hash,
        })
    }

    async fn load_active_shell(&self) -> Result<Option<(i32, ParsedShell)>, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;
        let Some(active_version) = self.get_active_version(&conn, &p).await? else {
            return Ok(None);
        };
        let Some(gzipped) = self.fetch_shell_blob(&conn, &p, active_version).await? else {
            return Ok(None);
        };
        let raw_bytes = gunzip_bytes(&gzipped)?;
        let html = String::from_utf8(raw_bytes).map_err(|err| {
            PublishDbError::ShellUnavailable(format!("__shell__ is not valid UTF-8: {err}"))
        })?;
        let parsed =
            parse_shell(&html).map_err(|err| PublishDbError::ShellUnavailable(err.to_string()))?;
        Ok(Some((active_version, parsed)))
    }

    async fn load_session_shell(
        &self,
        session_id: &str,
    ) -> Result<Option<(i32, ParsedShell)>, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;
        let manifest_sql = format!(
            r#"SELECT TOP 1 "VERSION" FROM "{p}_CONTENTMANIFEST" WHERE "SESSIONID" = ? AND "STATUS" = 'PUBLISHING'"#
        );
        let mut rs = exec_query_params(
            &conn,
            &manifest_sql,
            vec![HdbValue::STRING(session_id.to_owned())],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(None);
        };
        let mut iter = row.into_iter();
        let Some(version) = next_opt_i32(&mut iter).await? else {
            return Ok(None);
        };
        drop(rs);

        let blob_sql = format!(
            r#"SELECT TOP 1 "CONTENT" FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &blob_sql,
            vec![
                HdbValue::INT(version),
                HdbValue::STRING(SHELL_SLUG.to_owned()),
            ],
        )
        .await?;
        let Some(blob_row) = rs.next_row().await? else {
            return Ok(None);
        };
        let mut blob_iter = blob_row.into_iter();
        let gzipped_opt = match blob_iter.next() {
            Some(v) => hdb_value_to_opt_blob(v).await?,
            None => None,
        };
        let Some(gzipped) = gzipped_opt else {
            return Ok(None);
        };
        let raw_bytes = gunzip_bytes(&gzipped)?;
        let html = String::from_utf8(raw_bytes).map_err(|err| {
            PublishDbError::ShellUnavailable(format!("__shell__ is not valid UTF-8: {err}"))
        })?;
        let parsed =
            parse_shell(&html).map_err(|err| PublishDbError::ShellUnavailable(err.to_string()))?;
        Ok(Some((version, parsed)))
    }

    async fn load_prior_hashes(
        &self,
        prefix: &str,
    ) -> Result<HashMap<String, PriorHashEntry>, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;
        let escaped_like = format!(
            "{}%",
            prefix
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );

        let mut map = HashMap::new();
        if self.config.delta_read {
            let cur_sql = format!(
                r#"SELECT "SLUG", "CONTENTHASH", "BODYHASH" FROM "{p}_CONTENTCURRENT" WHERE "SLUG" LIKE ? ESCAPE '\'"#
            );
            if let Ok(mut rs) = exec_query_params(
                &conn,
                &cur_sql,
                vec![HdbValue::STRING(escaped_like.clone())],
            )
            .await
            {
                while let Some(row) = rs.next_row().await? {
                    let mut iter = row.into_iter();
                    let slug = next_opt_string(&mut iter).await?;
                    let content_hash = next_opt_string(&mut iter).await?;
                    let body_hash = next_opt_string(&mut iter).await?;
                    if let (Some(slug), Some(content_hash)) = (slug, content_hash)
                        && slug.starts_with(prefix)
                    {
                        map.insert(
                            slug,
                            PriorHashEntry {
                                content_hash,
                                body_hash,
                            },
                        );
                    }
                }
                if !map.is_empty() {
                    return Ok(map);
                }
            }
        }

        let Some(active_version) = self.get_active_version(&conn, &p).await? else {
            return Ok(map);
        };
        let files_sql = format!(
            r#"SELECT "SLUG", "CONTENTHASH", "BODYHASH" FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" LIKE ? ESCAPE '\'"#
        );
        let mut rs = exec_query_params(
            &conn,
            &files_sql,
            vec![
                HdbValue::INT(active_version),
                HdbValue::STRING(escaped_like),
            ],
        )
        .await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let slug = next_opt_string(&mut iter).await?;
            let content_hash = next_opt_string(&mut iter).await?;
            let body_hash = next_opt_string(&mut iter).await?;
            if let (Some(slug), Some(content_hash)) = (slug, content_hash)
                && slug.starts_with(prefix)
            {
                map.insert(
                    slug,
                    PriorHashEntry {
                        content_hash,
                        body_hash,
                    },
                );
            }
        }
        Ok(map)
    }

    async fn load_prior_manifest_tokens(&self) -> Result<PriorManifestTokens, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"SELECT TOP 1 "VERSION", "PIPELINETOKEN", "CONCEPTPHASETOKEN" FROM "{p}_CONTENTMANIFEST" WHERE "STATUS" = 'ACTIVE' ORDER BY "VERSION" DESC"#
        );
        let mut rs = conn.connection().query(&sql).await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(PriorManifestTokens::default());
        };
        let mut iter = row.into_iter();
        let active_version = next_opt_i32(&mut iter).await?;
        let pipeline_token = next_opt_string(&mut iter).await?;
        let concept_phase_token = next_opt_string(&mut iter).await?;
        drop(rs);

        let prior_shell_hash = match active_version {
            Some(ver) => match self.fetch_shell_blob(&conn, &p, ver).await? {
                Some(gz) => {
                    let raw = gunzip_bytes(&gz)?;
                    let html = String::from_utf8(raw).map_err(|err| {
                        PublishDbError::ShellUnavailable(format!("__shell__ invalid UTF-8: {err}"))
                    })?;
                    let parsed = parse_shell(&html)
                        .map_err(|err| PublishDbError::ShellUnavailable(err.to_string()))?;
                    Some(shell_hash(&parsed))
                }
                None => None,
            },
            None => None,
        };

        Ok(PriorManifestTokens {
            active_version,
            pipeline_token,
            concept_phase_token,
            prior_shell_hash,
        })
    }

    async fn compute_concept_input_digest(&self) -> Result<String, PublishDbError> {
        let _ = self.prefix()?;
        let conn = self.pool.get().await?;
        let mut results: Vec<(String, String, i64)> =
            Vec::with_capacity(CONCEPT_DIGEST_PROBES.len());

        for probe in CONCEPT_DIGEST_PROBES {
            let sql = build_concept_digest_probe_sql(&self.config.namespace, probe);
            let mut rs = conn.connection().query(&sql).await?;
            let (max_ts, count) = match rs.next_row().await? {
                Some(row) => {
                    let mut iter = row.into_iter();
                    let mx = next_opt_string(&mut iter).await?.unwrap_or_default();
                    let n = next_opt_i64(&mut iter).await?.unwrap_or(0);
                    (mx, n)
                }
                None => (String::new(), 0),
            };
            results.push((probe.logical_name.to_owned(), max_ts, count));
        }

        Ok(compute_digest_from_probe_results(&results))
    }

    async fn load_published_concepts(&self) -> Result<Vec<ConceptInput>, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;

        // 1. Published concepts (publish gate: publishedAt IS NOT NULL AND status = 'ACTIVE').
        struct RawConcept {
            id: String,
            slug: String,
            name: String,
            description: Option<String>,
        }
        let mut published: Vec<RawConcept> = Vec::new();
        let concepts_sql = format!(
            r#"SELECT "ID", "SLUG", "NAME", "DESCRIPTION", "DESCRIPTIONSTATUS" FROM "{p}_CONCEPTS" WHERE "PUBLISHEDAT" IS NOT NULL AND "STATUS" = 'ACTIVE' ORDER BY "SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&concepts_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?;
            let desc = next_opt_string(&mut iter).await?;
            let desc_status = next_opt_string(&mut iter).await?;
            if let (Some(id), Some(slug), Some(name)) = (id, slug, name) {
                // #2426 gate: only APPROVED descriptions render on-page.
                let approved_desc = if desc_status.as_deref() == Some("APPROVED") {
                    desc.filter(|d| !d.is_empty())
                } else {
                    None
                };
                published.push(RawConcept {
                    id,
                    slug: slug.to_lowercase(),
                    name,
                    description: approved_desc,
                });
            }
        }
        drop(rs);

        if published.is_empty() {
            return Ok(Vec::new());
        }

        let ids_set: HashSet<String> = published.iter().map(|c| c.id.clone()).collect();

        // 2. Tutorials teaching each concept (predicate='teaches').
        let mut teaches_by_concept: HashMap<String, Vec<ConceptTutorialRef>> = HashMap::new();
        let teaches_sql = format!(
            r#"SELECT l."CONCEPT_ID", t."SLUG", t."TITLE", t."EXPERIENCETAG", t."STEPCOUNT" FROM "{p}_TUTORIALCONCEPTLINKS" l JOIN "{p}_TUTORIALS" t ON t."ID" = l."TUTORIAL_ID" WHERE l."PREDICATE" = 'teaches' AND t."SLUG" IS NOT NULL AND t."TITLE" IS NOT NULL ORDER BY t."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&teaches_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let exp = next_opt_string(&mut iter).await?;
            let step_count = next_opt_i32(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                teaches_by_concept
                    .entry(cid)
                    .or_default()
                    .push(ConceptTutorialRef {
                        slug: slug.to_lowercase(),
                        title,
                        experience_tag: exp,
                        step_count,
                        description: None,
                    });
            }
        }
        drop(rs);

        // 3. Outgoing ConceptEdges (requires + relatedTo) and incoming requires (requiredBy).
        let mut requires_by_concept: HashMap<String, Vec<ConceptRef>> = HashMap::new();
        let mut related_by_concept: HashMap<String, Vec<ConceptRef>> = HashMap::new();
        let mut required_by_concept: HashMap<String, Vec<ConceptRef>> = HashMap::new();

        let out_edges_sql = format!(
            r#"SELECT e."SOURCE_ID", e."PREDICATE", t."SLUG", t."NAME", t."DESCRIPTION" FROM "{p}_CONCEPTEDGES" e JOIN "{p}_CONCEPTS" t ON t."ID" = e."TARGET_ID" WHERE e."STATUS" = 'ACTIVE' ORDER BY t."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&out_edges_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let sid = next_opt_string(&mut iter).await?;
            let pred = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?;
            let desc = next_opt_string(&mut iter).await?;
            if let (Some(sid), Some(pred), Some(slug), Some(name)) = (sid, pred, slug, name)
                && ids_set.contains(&sid)
            {
                let cref = ConceptRef {
                    slug: slug.to_lowercase(),
                    title: name,
                    description: desc.filter(|d| !d.is_empty()),
                };
                match pred.as_str() {
                    "requires" => requires_by_concept.entry(sid).or_default().push(cref),
                    "relatedTo" => related_by_concept.entry(sid).or_default().push(cref),
                    _ => {}
                }
            }
        }
        drop(rs);

        let in_edges_sql = format!(
            r#"SELECT e."TARGET_ID", s."SLUG", s."NAME", s."DESCRIPTION" FROM "{p}_CONCEPTEDGES" e JOIN "{p}_CONCEPTS" s ON s."ID" = e."SOURCE_ID" WHERE e."STATUS" = 'ACTIVE' AND e."PREDICATE" = 'requires' ORDER BY s."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&in_edges_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let tid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?;
            let desc = next_opt_string(&mut iter).await?;
            if let (Some(tid), Some(slug), Some(name)) = (tid, slug, name)
                && ids_set.contains(&tid)
            {
                required_by_concept
                    .entry(tid)
                    .or_default()
                    .push(ConceptRef {
                        slug: slug.to_lowercase(),
                        title: name,
                        description: desc.filter(|d| !d.is_empty()),
                    });
            }
        }
        drop(rs);

        // 4. Learning journeys.
        let mut journeys_by_concept: HashMap<String, Vec<LearningJourneyRef>> = HashMap::new();
        let lj_sql = format!(
            r#"SELECT l."CONCEPT_ID", j."SLUG", j."TITLE", j."URL", j."LEVEL", j."DURATIONHOURS" FROM "{p}_EXTERNAL_LEARNINGJOURNEYCONCEPTLINKS" l JOIN "{p}_EXTERNAL_LEARNINGJOURNEYS" j ON j."ID" = l."JOURNEY_ID" ORDER BY j."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&lj_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let level = next_opt_string(&mut iter).await?;
            let duration = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                journeys_by_concept
                    .entry(cid)
                    .or_default()
                    .push(LearningJourneyRef {
                        slug: slug.to_lowercase(),
                        title,
                        url,
                        level,
                        duration_hours: duration,
                    });
            }
        }
        drop(rs);

        // 5. Blog posts (top 8 newest per concept by postedAt DESC, slug ASC).
        let mut blogs_raw: HashMap<String, Vec<(String, BlogPostRef)>> = HashMap::new();
        let bp_sql = format!(
            r#"SELECT l."CONCEPT_ID", b."SLUG", b."TITLE", b."URL", b."AUTHORNAME", b."POSTEDAT" FROM "{p}_EXTERNAL_BLOGPOSTCONCEPTLINKS" l JOIN "{p}_EXTERNAL_BLOGPOSTS" b ON b."ID" = l."POST_ID""#
        );
        let mut rs = conn.connection().query(&bp_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let author = next_opt_string(&mut iter).await?;
            let posted = next_opt_string(&mut iter).await?.unwrap_or_default();
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                blogs_raw.entry(cid).or_default().push((
                    posted,
                    BlogPostRef {
                        slug: slug.to_lowercase(),
                        title,
                        url,
                        author_name: author,
                    },
                ));
            }
        }
        drop(rs);
        let mut blogs_by_concept: HashMap<String, Vec<BlogPostRef>> = HashMap::new();
        for (cid, mut rows) in blogs_raw {
            rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.slug.cmp(&b.1.slug)));
            rows.truncate(MAX_CONCEPT_EXTERNAL_ITEMS);
            blogs_by_concept.insert(cid, rows.into_iter().map(|(_, r)| r).collect());
        }

        // 6. Discovery Center missions (top 8 ordered by effortLevel ASC, slug ASC).
        let mut missions_by_concept: HashMap<String, Vec<DiscoveryMissionRef>> = HashMap::new();
        let dm_sql = format!(
            r#"SELECT l."CONCEPT_ID", m."SLUG", m."TITLE", m."URL", m."EFFORTLEVEL", m."CATEGORYSLUG" FROM "{p}_EXTERNAL_DISCOVERYMISSIONCONCEPTLINKS" l JOIN "{p}_EXTERNAL_DISCOVERYMISSIONS" m ON m."ID" = l."MISSION_ID" ORDER BY m."EFFORTLEVEL" ASC, m."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&dm_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let effort = next_opt_i32(&mut iter).await?.map(|n| n.to_string());
            let cat_slug = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                let list = missions_by_concept.entry(cid).or_default();
                if list.len() < MAX_CONCEPT_EXTERNAL_ITEMS {
                    list.push(DiscoveryMissionRef {
                        slug,
                        title,
                        url,
                        effort_level: effort,
                        category_label: cat_slug.as_deref().and_then(discovery_category_label),
                    });
                }
            }
        }
        drop(rs);

        // 7. Videos (LOB-safe: never selects description NCLOB; top 8 ordered by publishedAt DESC, slug ASC).
        let mut videos_by_concept: HashMap<String, Vec<VideoRef>> = HashMap::new();
        let vid_sql = format!(
            r#"SELECT l."CONCEPT_ID", v."SLUG", v."TITLE", v."URL", v."CHANNELTITLE" FROM "{p}_EXTERNAL_VIDEOCONCEPTLINKS" l JOIN "{p}_EXTERNAL_VIDEOS" v ON v."ID" = l."VIDEO_ID" ORDER BY v."PUBLISHEDAT" DESC, v."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&vid_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let channel_title = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                let list = videos_by_concept.entry(cid).or_default();
                if list.len() < MAX_CONCEPT_EXTERNAL_ITEMS {
                    list.push(VideoRef {
                        slug,
                        title,
                        url,
                        channel_title,
                    });
                }
            }
        }
        drop(rs);

        // 8. API Docs (LOB-safe: never selects description NCLOB; top 8 ordered by category ASC, title ASC, slug ASC).
        let mut apidocs_by_concept: HashMap<String, Vec<ApiDocRef>> = HashMap::new();
        let ad_sql = format!(
            r#"SELECT l."CONCEPT_ID", a."SLUG", a."TITLE", a."URL", a."CATEGORY", a."APITYPE" FROM "{p}_EXTERNAL_APIDOCCONCEPTLINKS" l JOIN "{p}_EXTERNAL_APIDOCS" a ON a."ID" = l."APIDOC_ID" ORDER BY a."CATEGORY" ASC, a."TITLE" ASC, a."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&ad_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let category = next_opt_string(&mut iter).await?;
            let api_type = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                let list = apidocs_by_concept.entry(cid).or_default();
                if list.len() < MAX_CONCEPT_EXTERNAL_ITEMS {
                    list.push(ApiDocRef {
                        slug,
                        title,
                        url,
                        category,
                        api_type,
                    });
                }
            }
        }
        drop(rs);

        // 9. Samples (LOB-safe; top 8 ordered by stars DESC, lastCommitAt DESC, slug ASC).
        let mut samples_by_concept: HashMap<String, Vec<SampleRef>> = HashMap::new();
        let sa_sql = format!(
            r#"SELECT l."CONCEPT_ID", s."SLUG", s."TITLE", s."URL", s."LANGUAGE" FROM "{p}_EXTERNAL_SAMPLECONCEPTLINKS" l JOIN "{p}_EXTERNAL_SAMPLES" s ON s."ID" = l."SAMPLE_ID" ORDER BY s."STARS" DESC, s."LASTCOMMITAT" DESC, s."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&sa_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let language = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                let list = samples_by_concept.entry(cid).or_default();
                if list.len() < MAX_CONCEPT_EXTERNAL_ITEMS {
                    list.push(SampleRef {
                        slug,
                        title,
                        url,
                        language,
                    });
                }
            }
        }
        drop(rs);

        // 10. Help Docs (LOB-safe; top 8 ordered by source ASC, title ASC, slug ASC).
        let mut helpdocs_by_concept: HashMap<String, Vec<HelpDocRef>> = HashMap::new();
        let hd_sql = format!(
            r#"SELECT l."CONCEPT_ID", h."SLUG", h."TITLE", h."URL", h."SOURCE" FROM "{p}_EXTERNAL_HELPDOCCONCEPTLINKS" l JOIN "{p}_EXTERNAL_HELPDOCS" h ON h."ID" = l."HELPDOC_ID" ORDER BY h."SOURCE" ASC, h."TITLE" ASC, h."SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&hd_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let source = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                let list = helpdocs_by_concept.entry(cid).or_default();
                if list.len() < MAX_CONCEPT_EXTERNAL_ITEMS {
                    list.push(HelpDocRef {
                        slug,
                        title,
                        url,
                        source_label: source.as_deref().map(help_doc_source_label),
                    });
                }
            }
        }
        drop(rs);

        // 11. Community Events (LOB-safe; TTL-filtered endDate/startDate within 30d grace, cap 5, startDate ASC, slug ASC).
        let cutoff_date = (Utc::now() - Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        let mut events_raw: HashMap<String, Vec<(String, CommunityEventRef)>> = HashMap::new();
        let ce_sql = format!(
            r#"SELECT l."CONCEPT_ID", e."SLUG", e."TITLE", e."URL", e."LOCATION", e."STARTDATE", e."ENDDATE" FROM "{p}_EXTERNAL_COMMUNITYEVENTCONCEPTLINKS" l JOIN "{p}_EXTERNAL_COMMUNITYEVENTS" e ON e."ID" = l."EVENT_ID""#
        );
        let mut rs = conn.connection().query(&ce_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let location = next_opt_string(&mut iter).await?;
            let start_date = next_opt_string(&mut iter).await?;
            let end_date = next_opt_string(&mut iter).await?;
            if let (Some(cid), Some(slug), Some(title)) = (cid, slug, title)
                && ids_set.contains(&cid)
            {
                let decay = end_date.as_deref().or(start_date.as_deref());
                if let Some(d) = decay {
                    let prefix_date: String = d.chars().take(10).collect();
                    if prefix_date.len() == 10 && prefix_date < cutoff_date {
                        continue;
                    }
                }
                events_raw.entry(cid).or_default().push((
                    start_date.unwrap_or_default(),
                    CommunityEventRef {
                        slug,
                        title,
                        url,
                        location,
                    },
                ));
            }
        }
        drop(rs);
        let mut events_by_concept: HashMap<String, Vec<CommunityEventRef>> = HashMap::new();
        for (cid, mut rows) in events_raw {
            rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.slug.cmp(&b.1.slug)));
            rows.truncate(MAX_CONCEPT_EVENTS);
            events_by_concept.insert(cid, rows.into_iter().map(|(_, r)| r).collect());
        }

        // 12. Stitch ConceptInput list.
        let out = published
            .into_iter()
            .map(|c| ConceptInput {
                slug: c.slug,
                name: c.name,
                description: c.description,
                teaches: teaches_by_concept.remove(&c.id).unwrap_or_default(),
                requires: requires_by_concept.remove(&c.id).unwrap_or_default(),
                required_by: required_by_concept.remove(&c.id).unwrap_or_default(),
                related_to: related_by_concept.remove(&c.id).unwrap_or_default(),
                learning_journeys: journeys_by_concept.remove(&c.id).unwrap_or_default(),
                help_docs: helpdocs_by_concept.remove(&c.id).unwrap_or_default(),
                blog_posts: blogs_by_concept.remove(&c.id).unwrap_or_default(),
                discovery_missions: missions_by_concept.remove(&c.id).unwrap_or_default(),
                videos: videos_by_concept.remove(&c.id).unwrap_or_default(),
                api_docs: apidocs_by_concept.remove(&c.id).unwrap_or_default(),
                samples: samples_by_concept.remove(&c.id).unwrap_or_default(),
                community_events: events_by_concept.remove(&c.id).unwrap_or_default(),
            })
            .collect();

        Ok(out)
    }

    async fn load_live_topics(&self) -> Result<Vec<TopicDetailInput>, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;

        let (live, tag_meta_by_path, tuts_by_tag, teaches) =
            self.load_live_tags_raw(&conn, &p).await?;
        if live.is_empty() {
            return Ok(Vec::new());
        }

        // Load corpus once (mirrors loadTopicCorpus in packages/core/topics-query.js).
        struct TutRow {
            id: String,
            slug: String,
            title: String,
            experience_tag: Option<String>,
        }
        let mut all_tuts: Vec<TutRow> = Vec::new();
        let tuts_sql =
            format!(r#"SELECT "ID", "SLUG", "TITLE", "EXPERIENCETAG" FROM "{p}_TUTORIALS""#);
        let mut rs = conn.connection().query(&tuts_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let exp = next_opt_string(&mut iter).await?;
            if let (Some(id), Some(slug), Some(title)) = (id, slug, title) {
                all_tuts.push(TutRow {
                    id,
                    slug: slug.to_lowercase(),
                    title,
                    experience_tag: exp,
                });
            }
        }
        drop(rs);

        let mut all_concepts: Vec<(String, String, String)> = Vec::new();
        let concepts_sql =
            format!(r#"SELECT "ID", "SLUG", "NAME" FROM "{p}_CONCEPTS" WHERE "STATUS" = 'ACTIVE'"#);
        let mut rs = conn.connection().query(&concepts_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?;
            if let (Some(id), Some(slug), Some(name)) = (id, slug, name) {
                all_concepts.push((id, slug, name));
            }
        }
        drop(rs);

        let mut rank_by_slug: HashMap<String, f64> = HashMap::new();
        let rank_sql = format!(r#"SELECT "SLUG", "SCORE" FROM "{p}_CONCEPTRANK""#);
        if let Ok(mut rs) = conn.connection().query(&rank_sql).await {
            while let Ok(Some(row)) = rs.next_row().await {
                let mut iter = row.into_iter();
                if let (Ok(Some(slug)), Ok(Some(score))) = (
                    next_opt_string(&mut iter).await,
                    next_opt_f64(&mut iter).await,
                ) {
                    rank_by_slug.insert(slug, score);
                }
            }
        }

        // Preload REVIEWED channel crosswalk joined with published non-broken Channels.
        let mut channels_by_md: HashMap<String, Vec<(i32, TopicRelatedChannel)>> = HashMap::new();
        let ch_sql = format!(
            r#"SELECT m."TOPICTAG", m."RELEVANCE", c."NAME", c."URL", c."OWNERTYPE", c."ISPUBLISHED", c."LINKSTATUS", c."LINKSTATUSOVERRIDE" FROM "{p}_CHANNELTOPICMAP" m JOIN "{p}_CHANNELS" c ON c."ID" = m."CHANNEL_ID" WHERE m."AUTHORINGSTATUS" = 'REVIEWED' ORDER BY m."RELEVANCE" DESC"#
        );
        if let Ok(mut rs) = conn.connection().query(&ch_sql).await {
            while let Ok(Some(row)) = rs.next_row().await {
                let mut iter = row.into_iter();
                let topic_tag = next_opt_string(&mut iter).await.ok().flatten();
                let relevance = next_opt_i32(&mut iter).await.ok().flatten().unwrap_or(50);
                let name = next_opt_string(&mut iter).await.ok().flatten();
                let url = next_opt_string(&mut iter).await.ok().flatten();
                let owner_type = next_opt_string(&mut iter).await.ok().flatten();
                let is_pub = next_opt_bool(&mut iter)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                let link_status = next_opt_string(&mut iter).await.ok().flatten();
                let link_override = next_opt_string(&mut iter).await.ok().flatten();
                let effective_status = link_override.or(link_status);
                if is_pub
                    && effective_status.as_deref() != Some("BROKEN")
                    && let (Some(tt), Some(name), Some(url)) = (topic_tag, name, url)
                {
                    channels_by_md.entry(tt).or_default().push((
                        relevance,
                        TopicRelatedChannel {
                            name,
                            url,
                            owner_type,
                        },
                    ));
                }
            }
        }

        let mut out = Vec::with_capacity(live.len());
        for tag in &live {
            let (tag_id_opt, sem_id_opt) = tag_meta_by_path
                .get(&tag.title_path)
                .map(|(id, sem)| (Some(id.as_str()), sem.clone()))
                .unwrap_or((None, None));
            let empty_set: HashSet<String> = HashSet::new();
            let tut_ids = tag_id_opt
                .and_then(|id| tuts_by_tag.get(id))
                .unwrap_or(&empty_set);

            let mut tutorials: Vec<TopicTutorialItem> = all_tuts
                .iter()
                .filter(|t| tut_ids.contains(&t.id))
                .map(|t| TopicTutorialItem {
                    href: format!("/tutorials/{}/", t.slug),
                    title: t.title.clone(),
                    is_new: false,
                    level: t.experience_tag.clone(),
                })
                .collect();
            tutorials.sort_by(|a, b| a.title.cmp(&b.title));
            tutorials.truncate(MAX_TOPIC_TUTORIALS);

            let concept_ids: HashSet<&str> = teaches
                .iter()
                .filter(|(tid, _)| tut_ids.contains(tid))
                .map(|(_, cid)| cid.as_str())
                .collect();
            let mut ranked_concepts: Vec<(f64, TopicConceptItem)> = all_concepts
                .iter()
                .filter(|(id, _, _)| concept_ids.contains(id.as_str()))
                .map(|(_, slug, name)| {
                    let rank = rank_by_slug.get(slug).copied().unwrap_or(0.0);
                    (
                        rank,
                        TopicConceptItem {
                            slug: slug.clone(),
                            name: name.clone(),
                        },
                    )
                })
                .collect();
            ranked_concepts.sort_by(|a, b| {
                b.0.partial_cmp(&a.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.name.cmp(&b.1.name))
            });
            ranked_concepts.truncate(MAX_TOPIC_CONCEPTS);
            let concepts: Vec<TopicConceptItem> =
                ranked_concepts.into_iter().map(|(_, c)| c).collect();

            let parent = if tag.segments.len() > 1 {
                &tag.segments[..tag.segments.len() - 1]
            } else {
                &[][..]
            };
            let mut related_tags: Vec<TopicRelatedTag> = live
                .iter()
                .filter(|other| other.slug != tag.slug && other.facet == tag.facet)
                .filter(|other| {
                    parent.is_empty()
                        || (other.segments.len() >= parent.len()
                            && parent
                                .iter()
                                .enumerate()
                                .all(|(i, seg)| other.segments[i] == *seg))
                })
                .map(|other| TopicRelatedTag {
                    slug: other.slug.clone(),
                    label: other.label.clone(),
                })
                .collect();
            related_tags.sort_by(|a, b| a.label.cmp(&b.label));
            related_tags.truncate(MAX_TOPIC_RELATED_TAGS);

            let md_tag = title_path_to_md_format(&tag.title_path);
            let related_channels: Vec<TopicRelatedChannel> = channels_by_md
                .get(&md_tag)
                .map(|rows| {
                    rows.iter()
                        .take(MAX_TOPIC_RELATED_CHANNELS)
                        .map(|(_, ch)| ch.clone())
                        .collect()
                })
                .unwrap_or_default();

            let sm_tech_ids = match sem_id_opt {
                Some(id) if !id.trim().is_empty() => vec![id],
                _ => Vec::new(),
            };

            out.push(TopicDetailInput {
                slug: tag.slug.clone(),
                label: tag.label.clone(),
                facet: tag.facet.clone(),
                tutorials,
                concepts,
                related_tags,
                related_channels,
                sm_tech_ids,
            });
        }

        Ok(out)
    }

    async fn load_published_channels(&self) -> Result<Vec<ChannelDetailInput>, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;

        // Build mdFormat -> (canonical_slug, label, tutorial_count) lookup from live tags.
        let mut by_md: HashMap<String, (String, String, usize)> = HashMap::new();
        if let Ok((live, _, _, _)) = self.load_live_tags_raw(&conn, &p).await {
            for tag in live {
                let md = title_path_to_md_format(&tag.title_path);
                if !md.is_empty() {
                    by_md.insert(md, (tag.slug, tag.label, tag.tutorial_count));
                }
            }
        }

        // Load all published channels.
        struct RawChannel {
            id: String,
            slug: String,
            name: String,
            url: Option<String>,
            purpose: Option<String>,
            owner_type: Option<String>,
        }
        let mut channels: Vec<RawChannel> = Vec::new();
        let ch_sql = format!(
            r#"SELECT "ID", "SLUG", "SOURCEID", "NAME", "URL", "PURPOSE", "OWNERTYPE" FROM "{p}_CHANNELS" WHERE "ISPUBLISHED" = TRUE ORDER BY "SLUG" ASC"#
        );
        let mut rs = conn.connection().query(&ch_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?;
            let source_id = next_opt_string(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            let purpose = next_opt_string(&mut iter).await?;
            let owner_type = next_opt_string(&mut iter).await?;
            let resolved_slug = slug
                .filter(|s| !s.trim().is_empty())
                .or(source_id)
                .map(|s| s.to_lowercase());
            if let (Some(id), Some(slug), Some(name)) = (id, resolved_slug, name) {
                channels.push(RawChannel {
                    id,
                    slug,
                    name,
                    url,
                    purpose: purpose.filter(|s| !s.is_empty()),
                    owner_type,
                });
            }
        }
        drop(rs);

        if channels.is_empty() {
            return Ok(Vec::new());
        }

        // Load REVIEWED ChannelTopicMap rows ordered by relevance DESC.
        let mut topics_by_channel: HashMap<String, Vec<ChannelTopicItem>> = HashMap::new();
        let map_sql = format!(
            r#"SELECT "CHANNEL_ID", "TOPICTAG", "RELEVANCE" FROM "{p}_CHANNELTOPICMAP" WHERE "AUTHORINGSTATUS" = 'REVIEWED' ORDER BY "RELEVANCE" DESC"#
        );
        let mut rs = conn.connection().query(&map_sql).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let cid = next_opt_string(&mut iter).await?;
            let topic_tag = next_opt_string(&mut iter).await?;
            let relevance = next_opt_i32(&mut iter).await?.unwrap_or(50);
            if let (Some(cid), Some(md)) = (cid, topic_tag) {
                let (topic_slug, label, tutorial_count) = match by_md.get(&md) {
                    Some((s, l, tc)) => (s.clone(), l.clone(), *tc),
                    None => {
                        let fallback: String = md
                            .replace('>', "-")
                            .chars()
                            .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                            .collect();
                        (fallback, md, 0)
                    }
                };
                topics_by_channel
                    .entry(cid)
                    .or_default()
                    .push(ChannelTopicItem {
                        slug: topic_slug,
                        label,
                        tutorial_count,
                        relevance,
                    });
            }
        }
        drop(rs);

        let out = channels
            .into_iter()
            .map(|ch| ChannelDetailInput {
                slug: ch.slug,
                name: ch.name,
                url: ch.url,
                purpose: ch.purpose,
                owner_type: ch.owner_type,
                topics: topics_by_channel.remove(&ch.id).unwrap_or_default(),
            })
            .collect();

        Ok(out)
    }

    async fn commit_session(
        &self,
        input: CommitSessionInput,
    ) -> Result<CommitSessionOutput, PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;

        // 1. Load manifest row for session_id.
        let find_sql = format!(
            r#"SELECT TOP 1 "VERSION", "STATUS", "FILECOUNT", "TOTALSIZEBYTES", "PUBLISHDURATIONMS", "TRIGGER", "INITIATOR" FROM "{p}_CONTENTMANIFEST" WHERE "SESSIONID" = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &find_sql,
            vec![HdbValue::STRING(input.session_id.clone())],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Err(PublishDbError::SessionNotFound(format!(
                "No manifest for sessionId {}",
                input.session_id
            )));
        };
        let mut iter = row.into_iter();
        let new_version = next_opt_i32(&mut iter).await?.ok_or_else(|| {
            PublishDbError::Database("ContentManifest.VERSION was NULL".to_owned())
        })?;
        let status = next_opt_string(&mut iter).await?.unwrap_or_default();
        let existing_file_count = next_opt_i64(&mut iter).await?.unwrap_or(0) as usize;
        let existing_total_bytes = next_opt_i64(&mut iter).await?.unwrap_or(0) as u64;
        let existing_duration_ms = next_opt_i64(&mut iter).await?.unwrap_or(0) as u64;
        let trigger_str = next_opt_string(&mut iter)
            .await?
            .unwrap_or_else(|| "unknown".into());
        let initiator_str = next_opt_string(&mut iter).await?;
        drop(rs);

        if status == "ACTIVE" {
            return Ok(CommitSessionOutput {
                version: new_version,
                file_count: existing_file_count,
                total_size_bytes: existing_total_bytes,
                duration_ms: existing_duration_ms,
                carried_forward: 0,
                fresh_slugs: Vec::new(),
                rejected_reverts: Vec::new(),
                allowed_reverts: Vec::new(),
                already_active: true,
            });
        }
        if status != "PUBLISHING" {
            return Err(PublishDbError::InvalidSessionState(format!(
                "Cannot commit session in status {status}"
            )));
        }

        let started = Instant::now();

        // 2. Capture freshly appended slugs & their sourceHashes before carry-forward.
        let fresh_sql =
            format!(r#"SELECT "SLUG", "SOURCEHASH" FROM "{p}_CONTENTFILES" WHERE "VERSION" = ?"#);
        let mut rs = exec_query_params(&conn, &fresh_sql, vec![HdbValue::INT(new_version)]).await?;
        let mut fresh_slugs: Vec<String> = Vec::new();
        let mut incoming_hashes: HashMap<String, String> = HashMap::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let slug = next_opt_string(&mut iter).await?;
            let src_hash = next_opt_string(&mut iter).await?;
            if let Some(slug) = slug {
                if let Some(sh) = src_hash {
                    incoming_hashes.insert(slug.clone(), sh);
                }
                fresh_slugs.push(slug);
            }
        }
        drop(rs);
        fresh_slugs.sort();

        // 3. #672 revert detection (unbounded versioned window, filtered in Rust to stay under HANA packet cap).
        let mut prior_history: HashMap<String, Vec<String>> = HashMap::new();
        if !incoming_hashes.is_empty() {
            let prior_sql = format!(
                r#"SELECT "SLUG", "SOURCEHASH" FROM "{p}_CONTENTFILES" WHERE "VERSION" < ? AND "SOURCEHASH" IS NOT NULL ORDER BY "SLUG" ASC, "VERSION" DESC"#
            );
            let mut rs =
                exec_query_params(&conn, &prior_sql, vec![HdbValue::INT(new_version)]).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let slug = next_opt_string(&mut iter).await?;
                let src_hash = next_opt_string(&mut iter).await?;
                if let (Some(slug), Some(sh)) = (slug, src_hash)
                    && incoming_hashes.contains_key(&slug)
                {
                    prior_history.entry(slug).or_default().push(sh);
                }
            }
            drop(rs);
        }

        let detected = detect_reverts_from_history(&incoming_hashes, &prior_history);
        let allow_set: HashSet<&str> = input
            .allow_revert_slugs
            .iter()
            .map(String::as_str)
            .collect();
        let mut allowed_reverts: Vec<String> = Vec::new();
        let mut rejected_reverts: Vec<RevertRecord> = Vec::new();
        let mut rejected_slugs: Vec<String> = Vec::new();

        for rec in detected {
            if allow_set.contains(rec.slug.as_str()) {
                allowed_reverts.push(rec.slug);
            } else {
                rejected_slugs.push(rec.slug.clone());
                rejected_reverts.push(rec);
            }
        }

        if !rejected_slugs.is_empty() {
            tracing::warn!(
                count = rejected_slugs.len(),
                "rejecting revert(s) during commit"
            );
            for chunk in rejected_slugs.chunks(SQL_CHUNK_SIZE) {
                let ph = placeholders(chunk.len());
                let del_sql = format!(
                    r#"DELETE FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" IN ({ph})"#
                );
                let mut params = Vec::with_capacity(chunk.len() + 1);
                params.push(HdbValue::INT(new_version));
                for s in chunk {
                    params.push(HdbValue::STRING(s.clone()));
                }
                exec_dml_params(&conn, &del_sql, params).await?;
            }
            let rej_set: HashSet<&str> = rejected_slugs.iter().map(String::as_str).collect();
            fresh_slugs.retain(|s| !rej_set.contains(s.as_str()));
        }

        // 4. Zero-copy in-HANA carry-forward unless delta_skip_carry_forward is enabled.
        let mut carried_forward: usize = 0;
        if !self.config.delta_skip_carry_forward
            && let Some(prev_version) = self.get_active_version(&conn, &p).await?
        {
            let cf_sql = build_carry_forward_sql(&self.config.namespace);
            carried_forward = exec_dml_params(
                &conn,
                &cf_sql,
                vec![
                    HdbValue::INT(new_version),
                    HdbValue::INT(prev_version),
                    HdbValue::INT(new_version),
                ],
            )
            .await?;
        }

        // 5. Zero-copy in-HANA Option B dual-write (fail-safe: never fails legacy commit).
        if self.config.delta_write && !fresh_slugs.is_empty() {
            for chunk in fresh_slugs.chunks(SQL_CHUNK_SIZE) {
                let cur_sql = build_dual_write_current_sql(&self.config.namespace, chunk.len());
                let mut cur_params = Vec::with_capacity(chunk.len() + 1);
                cur_params.push(HdbValue::INT(new_version));
                for s in chunk {
                    cur_params.push(HdbValue::STRING(s.clone()));
                }
                if let Err(err) = exec_dml_params(&conn, &cur_sql, cur_params).await {
                    tracing::error!(
                        error = %err,
                        "Option B dual-write ContentCurrent failed (non-fatal)"
                    );
                }

                let hist_sql = build_dual_write_history_sql(&self.config.namespace, chunk.len());
                let mut hist_params = Vec::with_capacity(chunk.len() + 1);
                hist_params.push(HdbValue::INT(new_version));
                for s in chunk {
                    hist_params.push(HdbValue::STRING(s.clone()));
                }
                if let Err(err) = exec_dml_params(&conn, &hist_sql, hist_params).await {
                    tracing::error!(
                        error = %err,
                        "Option B dual-write ContentHistory failed (non-fatal)"
                    );
                }
            }
        }

        // 6. Compute aggregate fileCount & totalSizeBytes for new_version.
        let agg_sql = format!(
            r#"SELECT COUNT(*), COALESCE(SUM("SIZEBYTES"), 0) FROM "{p}_CONTENTFILES" WHERE "VERSION" = ?"#
        );
        let mut rs = exec_query_params(&conn, &agg_sql, vec![HdbValue::INT(new_version)]).await?;
        let (file_count, total_size_bytes) = match rs.next_row().await? {
            Some(row) => {
                let mut iter = row.into_iter();
                let cnt = next_opt_i64(&mut iter).await?.unwrap_or(0) as usize;
                let sz = next_opt_i64(&mut iter).await?.unwrap_or(0) as u64;
                (cnt, sz)
            }
            None => (0, 0),
        };
        drop(rs);

        // 7. Safety-net progress recompute on public namespace for freshly published slugs.
        self.recompute_progress_for_version(&conn, &p, new_version, &fresh_slugs)
            .await?;

        // 8. Atomic manifest flip inside an explicit HANA transaction.
        let duration_ms = started.elapsed().as_millis() as u64;
        conn.connection().set_auto_commit(false).await;
        let flip_res: Result<(), PublishDbError> = async {
            let sup_sql = format!(
                r#"UPDATE "{p}_CONTENTMANIFEST" SET "STATUS" = 'SUPERSEDED', "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "STATUS" = 'ACTIVE' AND "VERSION" != ?"#
            );
            exec_dml_params(&conn, &sup_sql, vec![HdbValue::INT(new_version)]).await?;

            let act_sql = format!(
                r#"UPDATE "{p}_CONTENTMANIFEST" SET "STATUS" = 'ACTIVE', "FILECOUNT" = ?, "TOTALSIZEBYTES" = ?, "PUBLISHDURATIONMS" = ?, "PIPELINETOKEN" = ?, "CONCEPTPHASETOKEN" = ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "SESSIONID" = ?"#
            );
            exec_dml_params(
                &conn,
                &act_sql,
                vec![
                    HdbValue::INT(file_count as i32),
                    HdbValue::BIGINT(total_size_bytes as i64),
                    HdbValue::INT(duration_ms as i32),
                    opt_str_val(input.pipeline_token.as_deref()),
                    opt_str_val(input.concept_phase_token.as_deref()),
                    HdbValue::STRING(input.session_id.clone()),
                ],
            )
            .await?;

            conn.connection().commit().await?;
            Ok(())
        }
        .await;

        if flip_res.is_err() {
            let _ = conn.connection().rollback().await;
        }
        conn.connection().set_auto_commit(true).await;
        flip_res?;

        // 9. Release advisory lock & bump shared CDS_CACHING_CACHE generation.
        self.release_job_lock(&conn, &p, &input.session_id).await;
        self.bump_cache_generation(&conn).await;

        // 10. Best-effort PipelineLog SUCCESS + PublishTimings insert.
        let summary = format!(
            "Published v{new_version}: {} new + {carried_forward} carried = {file_count} slugs in {duration_ms}ms",
            fresh_slugs.len()
        );
        let log_end_sql = format!(
            r#"UPDATE "{p}_PIPELINELOG" SET "STATUS" = 'SUCCESS', "FINISHEDAT" = CURRENT_UTCTIMESTAMP, "DURATIONMS" = ?, "SUMMARY" = ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
        );
        let _ = exec_dml_params(
            &conn,
            &log_end_sql,
            vec![
                HdbValue::INT(duration_ms as i32),
                HdbValue::STRING(summary),
                HdbValue::STRING(input.session_id.clone()),
            ],
        )
        .await;

        if self.config.is_public_namespace() {
            let outcome = if rejected_reverts.is_empty() {
                "committed"
            } else {
                "rejected"
            };
            let mode: String = trigger_str.chars().take(16).collect();
            let timing_sql = format!(
                r#"INSERT INTO "{p}_PUBLISHTIMINGS" ("ID", "SESSIONID", "MANIFESTVERSION", "MODE", "INITIATOR", "SLUGCOUNT", "BEGINMS", "APPENDMSTOTAL", "COMMITMS", "TOTALMS", "OUTCOME", "CREATEDAT", "MODIFIEDAT") VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            let _ = exec_dml_params(
                &conn,
                &timing_sql,
                vec![
                    HdbValue::STRING(Uuid::new_v4().to_string()),
                    HdbValue::STRING(input.session_id.clone()),
                    HdbValue::INT(new_version),
                    HdbValue::STRING(mode),
                    opt_str_val(initiator_str.as_deref()),
                    HdbValue::INT(file_count as i32),
                    HdbValue::INT(duration_ms as i32),
                    HdbValue::INT(duration_ms as i32),
                    HdbValue::STRING(outcome.to_owned()),
                ],
            )
            .await;
        }

        Ok(CommitSessionOutput {
            version: new_version,
            file_count,
            total_size_bytes,
            duration_ms,
            carried_forward,
            fresh_slugs,
            rejected_reverts,
            allowed_reverts,
            already_active: false,
        })
    }

    async fn abort_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<(), PublishDbError> {
        let p = self.prefix()?;
        let conn = self.pool.get().await?;

        let find_sql = format!(
            r#"SELECT TOP 1 "VERSION", "STATUS", "TRIGGER" FROM "{p}_CONTENTMANIFEST" WHERE "SESSIONID" = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &find_sql,
            vec![HdbValue::STRING(session_id.to_owned())],
        )
        .await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(()); // idempotent
        };
        let mut iter = row.into_iter();
        let version = next_opt_i32(&mut iter).await?.unwrap_or(0);
        let status = next_opt_string(&mut iter).await?.unwrap_or_default();
        let trigger = next_opt_string(&mut iter).await?.unwrap_or_default();
        drop(rs);

        if status == "PUBLISHING" {
            let reason_str = reason.unwrap_or("unknown");
            let updated_trigger: String = format!("{trigger} [aborted: {reason_str}]")
                .chars()
                .take(500)
                .collect();
            let upd_sql = format!(
                r#"UPDATE "{p}_CONTENTMANIFEST" SET "STATUS" = 'FAILED', "TRIGGER" = ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "SESSIONID" = ?"#
            );
            exec_dml_params(
                &conn,
                &upd_sql,
                vec![
                    HdbValue::STRING(updated_trigger),
                    HdbValue::STRING(session_id.to_owned()),
                ],
            )
            .await?;

            self.release_job_lock(&conn, &p, session_id).await;

            // Best-effort PipelineLog FAILED update.
            let log_sql = format!(
                r#"UPDATE "{p}_PIPELINELOG" SET "STATUS" = 'FAILED', "FINISHEDAT" = CURRENT_UTCTIMESTAMP, "SUMMARY" = ?, "ERRORDETAILS" = ?, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
            );
            let _ = exec_dml_params(
                &conn,
                &log_sql,
                vec![
                    HdbValue::STRING(format!("Aborted v{version}: {reason_str}")),
                    opt_str_val(reason),
                    HdbValue::STRING(session_id.to_owned()),
                ],
            )
            .await;
        }

        Ok(())
    }

    async fn load_reference_tutorial_html(&self) -> Result<Option<String>, PublishDbError> {
        let p = validated_table_prefix(&self.config.namespace)?;
        let conn = self.pool.get().await?;
        let slug_sql = format!(
            r#"SELECT TOP 10 "SLUG" FROM "{p}_CONTENTCURRENT" WHERE "SLUG" != '__shell__' AND "SLUG" NOT LIKE 'page-%' AND "SLUG" NOT LIKE 'mission-%' AND "SLUG" NOT LIKE 'group-%' AND "SLUG" NOT LIKE 'topic-%' AND "SLUG" NOT LIKE 'concept-%' AND "SLUG" NOT LIKE 'channel-%' AND "SLUG" NOT LIKE 'puzzle-%' ORDER BY "SLUG" ASC"#
        );
        let mut rs = match exec_query_params(&conn, &slug_sql, vec![]).await {
            Ok(rs) => rs,
            Err(_) => return Ok(None),
        };
        let mut slugs = Vec::new();
        while let Some(row) = rs.next_row().await? {
            if let Some(s) = next_opt_string(&mut row.into_iter()).await? {
                slugs.push(s);
            }
        }
        drop(rs);

        let blob_sql =
            format!(r#"SELECT TOP 1 "CONTENT" FROM "{p}_CONTENTCURRENT" WHERE "SLUG" = ?"#);
        for slug in slugs {
            if let Ok(mut rs) =
                exec_query_params(&conn, &blob_sql, vec![HdbValue::STRING(slug)]).await
                && let Some(row) = rs.next_row().await?
                && let Some(val) = row.into_iter().next()
                && let Ok(Some(gz_bytes)) = hdb_value_to_opt_blob(val).await
                && let Ok(raw) = gunzip_bytes(&gz_bytes)
                && let Ok(html) = String::from_utf8(raw)
                && html.contains("rich-media.min.")
                && html.contains("related-graph-")
            {
                return Ok(Some(html));
            }
        }
        Ok(None)
    }

    async fn load_related_tutorials(
        &self,
        slug: &str,
        primary_tag: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String, Option<u32>)>, PublishDbError> {
        let cap = limit.clamp(1, 10);
        let p = validated_table_prefix(&self.config.namespace)?;
        let conn = self.pool.get().await?;
        let lower_slug = slug.trim().to_ascii_lowercase();
        let ptag = primary_tag.unwrap_or("").trim().to_owned();
        let sql = format!(
            r#"SELECT TOP {cap} "SLUG", "TITLE", "AVERAGETIMETOCOMPLETE" FROM "{p}_TUTORIALS" WHERE "STATUS" = 'ACTIVE' AND COALESCE("VISIBILITY", 'PUBLIC') != 'ROLE_GATED' AND LOWER("SLUG") != ? ORDER BY CASE WHEN "PRIMARYTAG" = ? AND ? != '' THEN 0 ELSE 1 END, "MODIFIEDAT" DESC"#
        );
        let mut rs = exec_query_params(
            &conn,
            &sql,
            vec![
                HdbValue::STRING(lower_slug),
                HdbValue::STRING(ptag.clone()),
                HdbValue::STRING(ptag),
            ],
        )
        .await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(s) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let title = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| s.clone());
            let mins = next_opt_i32(&mut iter)
                .await?
                .filter(|&n| n > 0)
                .map(|n| n as u32);
            out.push((s.to_ascii_lowercase(), title, mins));
        }
        Ok(out)
    }

    async fn load_seo_feed_rows(&self) -> Result<SeoFeedRows, PublishDbError> {
        let p = validated_table_prefix(&self.config.namespace)?;
        let conn = self.pool.get().await?;
        let mut out = SeoFeedRows::default();

        // 1. Active public tutorials (zero BLOB reads)
        let tut_sql = format!(
            r#"SELECT "SLUG", "TITLE", "DESCRIPTION", "EXPERIENCETAG", "AVERAGETIMETOCOMPLETE", "PRIMARYTAG", TO_NVARCHAR("MODIFIEDAT", 'YYYY-MM-DD') FROM "{p}_TUTORIALS" WHERE "STATUS" = 'ACTIVE' AND COALESCE("VISIBILITY", 'PUBLIC') != 'ROLE_GATED' ORDER BY "SLUG" ASC"#
        );
        let mut rs = exec_query_params(&conn, &tut_sql, vec![]).await?;
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(slug) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let slug = slug.trim().to_ascii_lowercase();
            if slug.is_empty() {
                continue;
            }
            let title = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| slug.clone());
            let description = next_opt_string(&mut iter).await?.unwrap_or_default();
            let level = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| "Beginner".to_owned());
            let time_minutes = next_opt_i32(&mut iter).await?.unwrap_or(0);
            let primary_tag = next_opt_string(&mut iter).await?.unwrap_or_default();
            let lastmod = next_opt_string(&mut iter)
                .await?
                .filter(|s| !s.trim().is_empty());
            out.tutorials.push(SeoTutorialRow {
                slug,
                title,
                description,
                level,
                time_minutes,
                primary_tag,
                author: "SAP Developers".to_owned(),
                lastmod,
            });
        }
        drop(rs);

        // 2. Active missions, groups, published concepts, published channels
        for (sql, target) in [
            (
                format!(
                    r#"SELECT "SLUG", TO_NVARCHAR("MODIFIEDAT", 'YYYY-MM-DD') FROM "{p}_MISSIONS" WHERE "STATUS" = 'ACTIVE' ORDER BY "SLUG" ASC"#
                ),
                &mut out.missions,
            ),
            (
                format!(
                    r#"SELECT "SLUG", TO_NVARCHAR("MODIFIEDAT", 'YYYY-MM-DD') FROM "{p}_GROUPS" WHERE "STATUS" = 'ACTIVE' ORDER BY "SLUG" ASC"#
                ),
                &mut out.groups,
            ),
            (
                format!(
                    r#"SELECT "SLUG", TO_NVARCHAR("MODIFIEDAT", 'YYYY-MM-DD') FROM "{p}_CONCEPTS" WHERE "PUBLISHEDAT" IS NOT NULL AND "STATUS" = 'ACTIVE' ORDER BY "SLUG" ASC"#
                ),
                &mut out.concepts,
            ),
            (
                format!(
                    r#"SELECT "SLUG", TO_NVARCHAR("MODIFIEDAT", 'YYYY-MM-DD') FROM "{p}_CHANNELS" WHERE "ISPUBLISHED" = TRUE ORDER BY "SLUG" ASC"#
                ),
                &mut out.channels,
            ),
        ] {
            if let Ok(mut rs) = exec_query_params(&conn, &sql, vec![]).await {
                while let Some(row) = rs.next_row().await? {
                    let mut iter = row.into_iter();
                    if let Some(slug) = next_opt_string(&mut iter).await? {
                        let clean = slug.trim().to_ascii_lowercase();
                        if !clean.is_empty() {
                            let lastmod = next_opt_string(&mut iter)
                                .await?
                                .filter(|s| !s.trim().is_empty());
                            target.push(SeoSlugRow {
                                slug: clean,
                                lastmod,
                            });
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    async fn record_publish_monitor_run(
        &self,
        input: PublishMonitorRunInput,
    ) -> Result<String, PublishDbError> {
        let github_run_id = truncate_chars(input.github_run_id.trim(), 64);
        if github_run_id.is_empty() {
            return Err(PublishDbError::BadInput(
                "githubRunId is required for ContentPublishRuns".into(),
            ));
        }

        let p = validated_table_prefix(&self.config.namespace)?;
        let conn = self.pool.get().await?;

        let channel = match input.channel.trim().to_ascii_lowercase().as_str() {
            "qa" => "qa",
            "dev" => "dev",
            _ => "prod",
        };
        let status = match input.status.trim().to_ascii_uppercase().as_str() {
            "QUEUED" => "QUEUED",
            "RUNNING" => "RUNNING",
            "SUCCESS" => "SUCCESS",
            "PARTIAL" => "PARTIAL",
            "FAILED" => "FAILED",
            "CANCELLED" => "CANCELLED",
            _ => "SUCCESS",
        };
        let slugs_norm: Vec<String> = input
            .slugs
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .take(500)
            .collect();
        let slugs_json = serde_json::to_string(&slugs_norm).unwrap_or_else(|_| "[]".to_owned());
        let slug_count = slugs_norm.len() as i32;
        let preview_urls_json = build_preview_urls_json(&slugs_norm, channel);
        let github_run_url = sanitize_https_url(input.github_run_url.as_deref(), 500);
        let pr_url = sanitize_https_url(input.pr_url.as_deref(), 500);
        let duration_ms = input.duration_ms.max(0);
        let duration_secs = duration_ms / 1000;
        let progress_pct = input.progress_pct.clamp(0, 100);
        let error_count = input.error_count.max(0);
        let published_count = input.published_count.max(0);

        let find_sql =
            format!(r#"SELECT TOP 1 "ID" FROM "{p}_CONTENTPUBLISHRUNS" WHERE "GITHUBRUNID" = ?"#);
        let mut rs = exec_query_params(
            &conn,
            &find_sql,
            vec![HdbValue::STRING(github_run_id.clone())],
        )
        .await?;
        let existing_id = match rs.next_row().await? {
            Some(row) => next_opt_string(&mut row.into_iter()).await?,
            None => None,
        };
        drop(rs);

        let run_id = if let Some(id) = existing_id {
            let upd_sql = format!(
                r#"UPDATE "{p}_CONTENTPUBLISHRUNS" SET "GITHUBRUNNUMBER" = COALESCE(?, "GITHUBRUNNUMBER"), "GITHUBRUNURL" = COALESCE(?, "GITHUBRUNURL"), "WORKFLOWNAME" = ?, "CHANNEL" = ?, "MODE" = ?, "TRIGGEREVENT" = ?, "TRIGGERSOURCE" = ?, "STATUS" = ?, "PROGRESSPCT" = ?, "CURRENTPHASE" = ?, "PHASELABEL" = ?, "SLUGS" = ?, "SLUGCOUNT" = ?, "PUBLISHEDCOUNT" = ?, "ERRORCOUNT" = ?, "SOURCEREPO" = COALESCE(?, "SOURCEREPO"), "SOURCEREF" = COALESCE(?, "SOURCEREF"), "PRNUMBER" = COALESCE(?, "PRNUMBER"), "PRURL" = COALESCE(?, "PRURL"), "ACTOR" = COALESCE(?, "ACTOR"), "INITIATOR" = ?, "MANIFESTVERSION" = COALESCE(?, "MANIFESTVERSION"), "PREVIEWURLS" = ?, "SUMMARY" = ?, "ERRORSUMMARY" = ?, "FINISHEDAT" = CURRENT_UTCTIMESTAMP, "DURATIONMS" = ?, "LASTHEARTBEATAT" = CURRENT_UTCTIMESTAMP, "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
            );
            exec_dml_params(
                &conn,
                &upd_sql,
                vec![
                    opt_i32_val(input.github_run_number),
                    opt_str_val(github_run_url.as_deref()),
                    HdbValue::STRING(truncate_chars(&input.workflow_name, 120)),
                    HdbValue::STRING(channel.to_owned()),
                    HdbValue::STRING(truncate_chars(&input.mode, 25)),
                    HdbValue::STRING(truncate_chars(&input.trigger_event, 40)),
                    HdbValue::STRING(truncate_chars(&input.trigger_source, 255)),
                    HdbValue::STRING(status.to_owned()),
                    HdbValue::INT(progress_pct),
                    HdbValue::STRING(truncate_chars(&input.current_phase, 60)),
                    HdbValue::STRING(truncate_chars(&input.phase_label, 200)),
                    HdbValue::STRING(slugs_json),
                    HdbValue::INT(slug_count),
                    HdbValue::INT(published_count),
                    HdbValue::INT(error_count),
                    opt_str_val(
                        input
                            .source_repo
                            .as_deref()
                            .map(|s| truncate_chars(s, 200))
                            .as_deref(),
                    ),
                    opt_str_val(
                        input
                            .source_ref
                            .as_deref()
                            .map(|s| truncate_chars(s, 120))
                            .as_deref(),
                    ),
                    opt_i32_val(input.pr_number),
                    opt_str_val(pr_url.as_deref()),
                    opt_str_val(
                        input
                            .actor
                            .as_deref()
                            .map(|s| truncate_chars(s, 120))
                            .as_deref(),
                    ),
                    HdbValue::STRING(truncate_chars(&input.initiator, 255)),
                    opt_i32_val(input.manifest_version),
                    HdbValue::STRING(preview_urls_json),
                    opt_str_val(
                        input
                            .summary
                            .as_deref()
                            .map(|s| truncate_chars(s, 2000))
                            .as_deref(),
                    ),
                    opt_str_val(
                        input
                            .error_summary
                            .as_deref()
                            .map(|s| truncate_chars(s, 2000))
                            .as_deref(),
                    ),
                    HdbValue::INT(duration_ms),
                    HdbValue::STRING(id.clone()),
                ],
            )
            .await?;
            id
        } else {
            let id = Uuid::new_v4().to_string();
            let ins_sql = format!(
                r#"INSERT INTO "{p}_CONTENTPUBLISHRUNS" ("ID", "GITHUBRUNID", "GITHUBRUNNUMBER", "GITHUBRUNURL", "WORKFLOWNAME", "CHANNEL", "MODE", "TRIGGEREVENT", "TRIGGERSOURCE", "STATUS", "PROGRESSPCT", "CURRENTPHASE", "PHASELABEL", "SLUGS", "SLUGCOUNT", "PUBLISHEDCOUNT", "ERRORCOUNT", "SOURCEREPO", "SOURCEREF", "PRNUMBER", "PRURL", "ACTOR", "INITIATOR", "MANIFESTVERSION", "PREVIEWURLS", "SUMMARY", "ERRORSUMMARY", "STARTEDAT", "FINISHEDAT", "DURATIONMS", "LASTHEARTBEATAT", "CREATEDAT", "MODIFIEDAT") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ADD_SECONDS(CURRENT_UTCTIMESTAMP, ?), CURRENT_UTCTIMESTAMP, ?, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
            );
            exec_dml_params(
                &conn,
                &ins_sql,
                vec![
                    HdbValue::STRING(id.clone()),
                    HdbValue::STRING(github_run_id),
                    opt_i32_val(input.github_run_number),
                    opt_str_val(github_run_url.as_deref()),
                    HdbValue::STRING(truncate_chars(&input.workflow_name, 120)),
                    HdbValue::STRING(channel.to_owned()),
                    HdbValue::STRING(truncate_chars(&input.mode, 25)),
                    HdbValue::STRING(truncate_chars(&input.trigger_event, 40)),
                    HdbValue::STRING(truncate_chars(&input.trigger_source, 255)),
                    HdbValue::STRING(status.to_owned()),
                    HdbValue::INT(progress_pct),
                    HdbValue::STRING(truncate_chars(&input.current_phase, 60)),
                    HdbValue::STRING(truncate_chars(&input.phase_label, 200)),
                    HdbValue::STRING(slugs_json),
                    HdbValue::INT(slug_count),
                    HdbValue::INT(published_count),
                    HdbValue::INT(error_count),
                    opt_str_val(
                        input
                            .source_repo
                            .as_deref()
                            .map(|s| truncate_chars(s, 200))
                            .as_deref(),
                    ),
                    opt_str_val(
                        input
                            .source_ref
                            .as_deref()
                            .map(|s| truncate_chars(s, 120))
                            .as_deref(),
                    ),
                    opt_i32_val(input.pr_number),
                    opt_str_val(pr_url.as_deref()),
                    opt_str_val(
                        input
                            .actor
                            .as_deref()
                            .map(|s| truncate_chars(s, 120))
                            .as_deref(),
                    ),
                    HdbValue::STRING(truncate_chars(&input.initiator, 255)),
                    opt_i32_val(input.manifest_version),
                    HdbValue::STRING(preview_urls_json),
                    opt_str_val(
                        input
                            .summary
                            .as_deref()
                            .map(|s| truncate_chars(s, 2000))
                            .as_deref(),
                    ),
                    opt_str_val(
                        input
                            .error_summary
                            .as_deref()
                            .map(|s| truncate_chars(s, 2000))
                            .as_deref(),
                    ),
                    HdbValue::INT(-duration_secs),
                    HdbValue::INT(duration_ms),
                ],
            )
            .await?;
            id
        };

        if !input.logs.is_empty() {
            let max_seq_sql = format!(
                r#"SELECT COALESCE(MAX("SEQ"), 0) FROM "{p}_CONTENTPUBLISHRUNLOGS" WHERE "RUN_ID" = ?"#
            );
            let mut rs =
                exec_query_params(&conn, &max_seq_sql, vec![HdbValue::STRING(run_id.clone())])
                    .await?;
            let mut next_seq = match rs.next_row().await? {
                Some(row) => next_opt_i32(&mut row.into_iter()).await?.unwrap_or(0) + 1,
                None => 1,
            };
            drop(rs);

            let ins_log_sql = format!(
                r#"INSERT INTO "{p}_CONTENTPUBLISHRUNLOGS" ("ID", "RUN_ID", "SEQ", "TIMESTAMP", "PHASE", "LEVEL", "SLUG", "MESSAGE", "DETAILS") VALUES (?, ?, ?, CURRENT_UTCTIMESTAMP, ?, ?, ?, ?, ?)"#
            );
            for entry in input.logs.iter().take(200) {
                let level = match entry.level.trim().to_ascii_uppercase().as_str() {
                    "ERROR" => "ERROR",
                    "WARN" => "WARN",
                    _ => "INFO",
                };
                exec_dml_params(
                    &conn,
                    &ins_log_sql,
                    vec![
                        HdbValue::STRING(Uuid::new_v4().to_string()),
                        HdbValue::STRING(run_id.clone()),
                        HdbValue::INT(next_seq),
                        HdbValue::STRING(truncate_chars(&entry.phase, 60)),
                        HdbValue::STRING(level.to_owned()),
                        opt_str_val(
                            entry
                                .slug
                                .as_deref()
                                .map(|s| truncate_chars(&s.trim().to_ascii_lowercase(), 255))
                                .as_deref(),
                        ),
                        HdbValue::STRING(truncate_chars(&entry.message, 2000)),
                        opt_str_val(
                            entry
                                .details
                                .as_deref()
                                .map(|s| truncate_chars(s, 32000))
                                .as_deref(),
                        ),
                    ],
                )
                .await?;
                next_seq += 1;
            }
        }

        Ok(run_id)
    }

    async fn load_repo_catalog_entries(
        &self,
        slugs: &[String],
    ) -> Result<HashMap<String, RepoCatalogEntry>, PublishDbError> {
        let normalized: Vec<String> = slugs
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if normalized.is_empty() {
            return Ok(HashMap::new());
        }

        let p = validated_table_prefix(&self.config.namespace)?;
        let conn = self.pool.get().await?;
        let mut out = HashMap::with_capacity(normalized.len());

        for chunk in normalized.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT "SLUG", "OWNER", "REPO", "BRANCH" FROM "{p}_REPOCATALOG" WHERE LOWER("SLUG") IN ({ph})"#
            );
            let params: Vec<HdbValue<'_>> =
                chunk.iter().map(|s| HdbValue::STRING(s.clone())).collect();
            let mut rs = exec_query_params(&conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let Some(slug) = next_opt_string(&mut iter).await? else {
                    continue;
                };
                let owner = next_opt_string(&mut iter).await?;
                let Some(repo) = next_opt_string(&mut iter)
                    .await?
                    .filter(|r| !r.trim().is_empty())
                else {
                    continue;
                };
                let branch = next_opt_string(&mut iter).await?;
                let key = slug.trim().to_ascii_lowercase();
                out.insert(
                    key,
                    RepoCatalogEntry {
                        slug,
                        owner,
                        repo,
                        branch,
                    },
                );
            }
        }

        Ok(out)
    }

    async fn health_check(&self) -> Result<(), PublishDbError> {
        let conn = self.pool.get().await?;
        if conn.ping().await {
            Ok(())
        } else {
            Err(PublishDbError::Database(
                "HANA ping (SELECT 1 FROM DUMMY) failed".to_owned(),
            ))
        }
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn sanitize_https_url(raw: Option<&str>, max_len: usize) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.starts_with("https://") && trimmed.len() > "https://".len() {
        Some(truncate_chars(trimmed, max_len))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Low-level hdbconnect_async parameter & row decoding helpers
// ---------------------------------------------------------------------------

fn opt_str_val(val: Option<&str>) -> HdbValue<'static> {
    match val {
        Some(s) => HdbValue::STRING(s.to_owned()),
        None => HdbValue::NULL,
    }
}

fn opt_i32_val(val: Option<i32>) -> HdbValue<'static> {
    match val {
        Some(n) => HdbValue::INT(n),
        None => HdbValue::NULL,
    }
}

fn opt_bool_val(val: Option<bool>) -> HdbValue<'static> {
    match val {
        Some(b) => HdbValue::BOOLEAN(b),
        None => HdbValue::NULL,
    }
}

fn opt_blob_val(val: Option<&[u8]>) -> HdbValue<'static> {
    match val {
        Some(bytes) => HdbValue::BINARY(bytes.to_vec()),
        None => HdbValue::NULL,
    }
}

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
) -> Result<ResultSet, PublishDbError> {
    let mut stmt = conn.connection().prepare(sql).await?;
    let resp = stmt.execute_row(params).await?;
    Ok(resp.into_result_set()?)
}

async fn exec_dml_params(
    conn: &PooledHana,
    sql: &str,
    params: Vec<HdbValue<'_>>,
) -> Result<usize, PublishDbError> {
    let mut stmt = conn.connection().prepare(sql).await?;
    let resp = stmt.execute_row(params).await?;
    Ok(response_affected_rows(resp))
}

async fn next_opt_string(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<String>, PublishDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_string(v).await,
        None => Ok(None),
    }
}

async fn next_opt_i32(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<i32>, PublishDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_i32(v).await,
        None => Ok(None),
    }
}

async fn next_opt_i64(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<i64>, PublishDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_i64(v).await,
        None => Ok(None),
    }
}

async fn next_opt_f64(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<f64>, PublishDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_f64(v).await,
        None => Ok(None),
    }
}

async fn next_opt_bool(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<bool>, PublishDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_bool(v).await,
        None => Ok(None),
    }
}

async fn hdb_value_to_opt_string(val: HdbValue<'_>) -> Result<Option<String>, PublishDbError> {
    match val {
        HdbValue::NULL => Ok(None),
        HdbValue::STRING(s) => Ok(Some(s)),
        HdbValue::STR(s) => Ok(Some(s.to_owned())),
        HdbValue::DBSTRING(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        HdbValue::ASYNC_CLOB(clob) => Ok(Some(clob.into_string().await?)),
        HdbValue::ASYNC_NCLOB(nclob) => Ok(Some(nclob.into_string().await?)),
        other => Ok(Some(format!("{other}"))),
    }
}

async fn hdb_value_to_opt_blob(val: HdbValue<'_>) -> Result<Option<Vec<u8>>, PublishDbError> {
    let bytes = match val {
        HdbValue::NULL => return Ok(None),
        HdbValue::ASYNC_BLOB(blob) => blob.into_bytes().await?,
        HdbValue::BINARY(bytes) | HdbValue::DBSTRING(bytes) => bytes,
        HdbValue::STRING(s) => s.into_bytes(),
        HdbValue::STR(s) => s.as_bytes().to_vec(),
        HdbValue::ASYNC_CLOB(clob) => clob.into_string().await?.into_bytes(),
        HdbValue::ASYNC_NCLOB(nclob) => nclob.into_string().await?.into_bytes(),
        other => {
            return Err(PublishDbError::Database(format!(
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

async fn hdb_value_to_opt_i64(val: HdbValue<'_>) -> Result<Option<i64>, PublishDbError> {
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
                .map_err(|e| PublishDbError::Database(format!("invalid integer {s:?}: {e}")))
        }
    }
}

async fn hdb_value_to_opt_i32(val: HdbValue<'_>) -> Result<Option<i32>, PublishDbError> {
    match hdb_value_to_opt_i64(val).await? {
        Some(n) => i32::try_from(n)
            .map(Some)
            .map_err(|e| PublishDbError::Database(format!("i32 overflow for {n}: {e}"))),
        None => Ok(None),
    }
}

async fn hdb_value_to_opt_f64(val: HdbValue<'_>) -> Result<Option<f64>, PublishDbError> {
    match val {
        HdbValue::NULL => Ok(None),
        HdbValue::REAL(n) => Ok(Some(f64::from(n))),
        HdbValue::DOUBLE(n) => Ok(Some(n)),
        HdbValue::INT(n) => Ok(Some(f64::from(n))),
        HdbValue::BIGINT(n) => Ok(Some(n as f64)),
        other => {
            let s = hdb_value_to_opt_string(other).await?.unwrap_or_default();
            s.trim()
                .parse::<f64>()
                .map(Some)
                .map_err(|e| PublishDbError::Database(format!("invalid float {s:?}: {e}")))
        }
    }
}

async fn hdb_value_to_opt_bool(val: HdbValue<'_>) -> Result<Option<bool>, PublishDbError> {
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
