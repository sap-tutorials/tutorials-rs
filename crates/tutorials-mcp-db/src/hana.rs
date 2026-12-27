//! Production SAP HANA [`HanaMcpStore`] wrapping [`sap_hdbhelper_pool::HanaPool`].
//!
//! Uses pure-async `hdbconnect_async` parameterized prepared statements against the
//! `"COM_SAP_DEVELOPERS_IMS_*"` and `"COM_SAP_DEVELOPERS_IMS_EXTERNAL_*"` tables.
//! Honors HANA LOB rules (dedicated single-column BLOB/NCLOB reads via `into_bytes().await` /
//! `into_string().await`), `VISIBILITY != 'ROLE_GATED'` when `!has_prerelease`,
//! `STATUS != 'INACTIVE'`, and `ANONYMIZEDAT IS NULL`.

use crate::error::McpDbError;
use crate::models::{
    ChannelHit, CommunityEventHit, CompletedStepsResult, ConceptResource, DeveloperMemoryItem,
    JwtPrincipalClaims, KgArmEntry, KgCommunityMember, KgCommunityResult, KgConceptSearchHit,
    KgLearningPathResult, KgNeighborhoodResult, KgSearchConceptsResult, KgTutorialSearchHit,
    MissionDetail, MissionListItem, MissionTutorialEntry, MyEventItem, MyMemoriesResult,
    MyMissionItem, MyTutorialItem, OwnedTutorialItem, PatValidationResult, RecommendedItem,
    ResolvedUser, ResourceListEntry, ResourceStepEntry, SapTermHit, SearchTutorialHit,
    SharedConceptItem, SlugAvailability, TaxonomyTagItem, TechEdSessionHit, TutorialContentBlob,
    TutorialFeedbackItem, TutorialResource, TutorialStepSummary, TutorialSummary,
};
use crate::store::{
    ForYouCandidateRow, LearningPathGraph, McpStore, PersonaProfile, RESOURCE_LIST_CAP,
    RequiresEdge, compute_learning_path, compute_review_freshness, has_local_prerelease_scope,
    has_prerelease_scope, memory_category_order, parse_json_string_array, parse_timestamp_utc,
    rank_for_you_candidates, sanitize_jwt_scopes, tier2_sap_id_for_principal,
    title_path_to_md_format,
};
use async_trait::async_trait;
use chrono::Utc;
use sap_hdbhelper_pool::hdbconnect_async::{HdbResponse, HdbReturnValue, HdbValue, ResultSet, Row};
use sap_hdbhelper_pool::{HanaPool, PooledHana};
use std::collections::{HashMap, HashSet};
use tutorials_shell::sha256_hex;

/// Maximum bound parameters per `IN (...)` chunk (stays well below HANA packet limits).
const SQL_CHUNK_SIZE: usize = 500;

/// Core IMS HANA table prefix.
const P: &str = "COM_SAP_DEVELOPERS_IMS";
/// External-content HANA table prefix (`db/external-content.cds` & `db/external/teched.cds`).
const P_EXT: &str = "COM_SAP_DEVELOPERS_IMS_EXTERNAL";

/// SAP HANA implementation of [`McpStore`] backed by [`sap_hdbhelper_pool::HanaPool`].
#[derive(Clone)]
pub struct HanaMcpStore {
    pool: HanaPool,
}

impl HanaMcpStore {
    /// Wrap a [`HanaPool`] in a [`HanaMcpStore`].
    #[must_use]
    pub fn new(pool: HanaPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying [`HanaPool`].
    #[must_use]
    pub fn pool(&self) -> &HanaPool {
        &self.pool
    }

    /// Load a non-anonymized `Users` row by primary key `ID`.
    async fn load_active_user_by_id(
        conn: &PooledHana,
        user_id: &str,
    ) -> Result<Option<DbUserRow>, McpDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "ID", "SAPID", "EMAIL", "FIRSTNAME", "LASTNAME", "DISPLAYNAME" FROM "{P}_USERS" WHERE "ID" = ? AND "ANONYMIZEDAT" IS NULL"#
        );
        let mut rs =
            exec_query_params(conn, &sql, vec![HdbValue::STRING(user_id.to_owned())]).await?;
        decode_user_row(&mut rs).await
    }

    /// Load a non-anonymized `Users` row by canonical `SAPID`.
    async fn load_active_user_by_sap_id(
        conn: &PooledHana,
        sap_id: &str,
    ) -> Result<Option<DbUserRow>, McpDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "ID", "SAPID", "EMAIL", "FIRSTNAME", "LASTNAME", "DISPLAYNAME" FROM "{P}_USERS" WHERE "SAPID" = ? AND "ANONYMIZEDAT" IS NULL"#
        );
        let mut rs =
            exec_query_params(conn, &sql, vec![HdbValue::STRING(sap_id.to_owned())]).await?;
        decode_user_row(&mut rs).await
    }

    /// Check whether `user_id` currently holds a non-expired `AdminGrants` row (fail-closed).
    async fn has_active_admin_grant(conn: &PooledHana, user_id: &str) -> bool {
        let sql = format!(
            r#"SELECT TOP 1 "ID" FROM "{P}_ADMINGRANTS" WHERE "USER_ID" = ? AND "EXPIRESAT" > CURRENT_UTCTIMESTAMP"#
        );
        match exec_query_params(conn, &sql, vec![HdbValue::STRING(user_id.to_owned())]).await {
            Ok(mut rs) => matches!(rs.next_row().await, Ok(Some(_))),
            Err(err) => {
                tracing::warn!(user_id, error = %err, "AdminGrants lookup failed (fail-closed)");
                false
            }
        }
    }

    /// Resolve all tutorial UUIDs owned or authored by `user` (3 signals: `author_ID`, `ownerEmail`, `owner`).
    async fn resolve_owned_tutorial_ids(
        conn: &PooledHana,
        user: &ResolvedUser,
    ) -> Result<HashSet<String>, McpDbError> {
        let mut owned = HashSet::new();

        // Signal 1: strict author FK
        let sql_author = format!(r#"SELECT "ID" FROM "{P}_TUTORIALS" WHERE "AUTHOR_ID" = ?"#);
        let mut rs = exec_query_params(
            conn,
            &sql_author,
            vec![HdbValue::STRING(user.db_user_id.clone())],
        )
        .await?;
        while let Some(row) = rs.next_row().await? {
            if let Some(id) = next_opt_string(&mut row.into_iter()).await? {
                owned.insert(id);
            }
        }
        drop(rs);

        let db_user = Self::load_active_user_by_id(conn, &user.db_user_id).await?;
        let email = db_user
            .as_ref()
            .and_then(|u| u.email.as_deref())
            .or(user.email.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let full_name = db_user.as_ref().and_then(|u| {
            let s = format!(
                "{} {}",
                u.first_name.as_deref().unwrap_or(""),
                u.last_name.as_deref().unwrap_or("")
            );
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        });
        let display_name = db_user
            .as_ref()
            .and_then(|u| u.display_name.as_deref())
            .or(user.display_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        // Signal 3: TutorialMeta.ownerEmail
        if let Some(ref e) = email {
            let sql_email =
                format!(r#"SELECT "TUTORIAL_ID" FROM "{P}_TUTORIALMETA" WHERE "OWNEREMAIL" = ?"#);
            let mut rs =
                exec_query_params(conn, &sql_email, vec![HdbValue::STRING(e.clone())]).await?;
            while let Some(row) = rs.next_row().await? {
                if let Some(tid) = next_opt_string(&mut row.into_iter()).await? {
                    owned.insert(tid);
                }
            }
        }

        // Signal 4: TutorialMeta.owner IN (email, fullName, displayName)
        let mut candidates: Vec<String> = Vec::new();
        for cand in [email, full_name, display_name].into_iter().flatten() {
            if !candidates.contains(&cand) {
                candidates.push(cand);
            }
        }
        if !candidates.is_empty() {
            let ph = placeholders(candidates.len());
            let sql_owner =
                format!(r#"SELECT "TUTORIAL_ID" FROM "{P}_TUTORIALMETA" WHERE "OWNER" IN ({ph})"#);
            let params = candidates.into_iter().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(conn, &sql_owner, params).await?;
            while let Some(row) = rs.next_row().await? {
                if let Some(tid) = next_opt_string(&mut row.into_iter()).await? {
                    owned.insert(tid);
                }
            }
        }

        Ok(owned)
    }

    async fn get_active_manifest_version(conn: &PooledHana) -> Result<Option<i32>, McpDbError> {
        let sql = format!(
            r#"SELECT TOP 1 "VERSION" FROM "{P}_CONTENTMANIFEST" WHERE "STATUS" = 'ACTIVE' ORDER BY "VERSION" DESC"#
        );
        let mut rs = conn.connection().query(&sql).await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(None);
        };
        next_opt_i32(&mut row.into_iter()).await
    }

    async fn load_repo_provenance(
        conn: &PooledHana,
        lc_slug: &str,
    ) -> (Option<String>, Option<String>) {
        let sql = format!(
            r#"SELECT TOP 1 "REPO", "BRANCH" FROM "{P}_REPOCATALOG" WHERE LOWER("SLUG") = ?"#
        );
        match exec_query_params(conn, &sql, vec![HdbValue::STRING(lc_slug.to_owned())]).await {
            Ok(mut rs) => match rs.next_row().await {
                Ok(Some(row)) => {
                    let mut iter = row.into_iter();
                    let repo = next_opt_string(&mut iter).await.ok().flatten();
                    let branch = next_opt_string(&mut iter).await.ok().flatten();
                    (repo, branch)
                }
                _ => (None, None),
            },
            Err(err) => {
                tracing::warn!(slug = lc_slug, error = %err, "RepoCatalog lookup failed (fail-open)");
                (None, None)
            }
        }
    }

    async fn load_recommended_for_kind(
        &self,
        user_id: &str,
        kind: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError> {
        let conn = self.pool.get().await?;
        let prefs_sql = format!(
            r#"SELECT TOP 1 "ROLE", "DEPLOYMENT" FROM "{P}_USERLEARNINGPREFERENCES" WHERE "USER_ID" = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &prefs_sql,
            vec![HdbValue::STRING(user_id.to_owned())],
        )
        .await?;
        let profile = match rs.next_row().await? {
            Some(row) => {
                let mut iter = row.into_iter();
                PersonaProfile {
                    role: next_opt_string(&mut iter).await?,
                    deployment: next_opt_string(&mut iter).await?,
                }
            }
            None => PersonaProfile::default(),
        };
        drop(rs);

        let cand_sql = format!(
            r#"SELECT "KIND", "TARGETSLUG", "TITLE", "DESCRIPTION", TO_NVARCHAR(SUBSTRING("PERSONATAGS", 1, 4000)), "PERSONAWEIGHT", TO_NVARCHAR(SUBSTRING("PERSONAHIDDEN", 1, 4000)), "SORTORDER" FROM "{P}_HOMEPAGEFORYOUCANDIDATES" WHERE "ACTIVE" = TRUE AND "KIND" = ?"#
        );
        let mut rs =
            exec_query_params(&conn, &cand_sql, vec![HdbValue::STRING(kind.to_owned())]).await?;
        let mut candidates = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let row_kind = next_opt_string(&mut iter).await?.unwrap_or_default();
            let target_slug = next_opt_string(&mut iter).await?;
            let title = next_opt_string(&mut iter).await?;
            let description = next_opt_string(&mut iter).await?;
            let persona_tags_raw = next_opt_string(&mut iter).await?;
            let persona_weight = next_opt_i32(&mut iter).await?.unwrap_or(0);
            let persona_hidden_raw = next_opt_string(&mut iter).await?;
            let sort_order = next_opt_i32(&mut iter).await?;
            candidates.push(ForYouCandidateRow {
                kind: row_kind,
                target_slug,
                title,
                description,
                persona_tags: parse_json_string_array(persona_tags_raw.as_deref()),
                persona_weight,
                persona_hidden: parse_json_string_array(persona_hidden_raw.as_deref()),
                sort_order,
                active: true,
            });
        }

        Ok(rank_for_you_candidates(&candidates, &profile, kind, limit))
    }
}

#[derive(Debug, Clone)]
struct DbUserRow {
    id: String,
    sap_id: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    display_name: Option<String>,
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
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }
}

async fn decode_user_row(rs: &mut ResultSet) -> Result<Option<DbUserRow>, McpDbError> {
    let Some(row) = rs.next_row().await? else {
        return Ok(None);
    };
    let mut iter = row.into_iter();
    let Some(id) = next_opt_string(&mut iter).await? else {
        return Ok(None);
    };
    Ok(Some(DbUserRow {
        id,
        sap_id: next_opt_string(&mut iter).await?,
        email: next_opt_string(&mut iter).await?,
        first_name: next_opt_string(&mut iter).await?,
        last_name: next_opt_string(&mut iter).await?,
        display_name: next_opt_string(&mut iter).await?,
    }))
}

fn visibility_clause(has_prerelease: bool, alias: &str) -> String {
    if has_prerelease {
        format!(r#"({alias}"STATUS" IS NULL OR {alias}"STATUS" != 'INACTIVE')"#)
    } else {
        format!(
            r#"({alias}"STATUS" IS NULL OR {alias}"STATUS" != 'INACTIVE') AND ({alias}"VISIBILITY" IS NULL OR {alias}"VISIBILITY" != 'ROLE_GATED')"#
        )
    }
}

// ---------------------------------------------------------------------------
// McpStore implementation for SAP HANA
// ---------------------------------------------------------------------------

#[async_trait]
impl McpStore for HanaMcpStore {
    async fn health_check(&self) -> Result<(), McpDbError> {
        let conn = self.pool.get().await?;
        if conn.ping().await {
            Ok(())
        } else {
            Err(McpDbError::Database(
                "HANA ping (SELECT 1 FROM DUMMY) failed".into(),
            ))
        }
    }

    async fn validate_pat(&self, raw_pat: &str) -> Result<PatValidationResult, McpDbError> {
        if raw_pat.is_empty() || !raw_pat.starts_with("pat_") {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }
        let hash_hex = sha256_hex(raw_pat.as_bytes());
        let conn = self.pool.get().await?;

        let pat_sql = format!(
            r#"SELECT TOP 1 "ID", "USER_ID", TO_NVARCHAR(SUBSTRING("SCOPES", 1, 4000)), "EXPIRESAT", "REVOKEDAT" FROM "{P}_PATS" WHERE "HASHHEX" = ?"#
        );
        let mut rs = exec_query_params(&conn, &pat_sql, vec![HdbValue::STRING(hash_hex)]).await?;
        let Some(row) = rs.next_row().await? else {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        };
        let mut iter = row.into_iter();
        let pat_id = next_opt_string(&mut iter)
            .await?
            .ok_or_else(|| McpDbError::Unauthorized("invalid_token".into()))?;
        let user_id = next_opt_string(&mut iter)
            .await?
            .ok_or_else(|| McpDbError::Unauthorized("invalid_token".into()))?;
        let scopes_raw = next_opt_string(&mut iter).await?;
        let expires_at = next_opt_string(&mut iter).await?;
        let revoked_at = next_opt_string(&mut iter).await?;
        drop(rs);

        if revoked_at.is_some() {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }
        if let Some(exp) = expires_at.as_deref()
            && let Some(exp_dt) = parse_timestamp_utc(exp)
            && exp_dt <= Utc::now()
        {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }

        let Some(user) = Self::load_active_user_by_id(&conn, &user_id).await? else {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        };

        let raw_scopes = parse_json_string_array(scopes_raw.as_deref());
        let mut roles: Vec<String> = Vec::new();
        let mut has_pat_write = false;
        if raw_scopes.iter().any(|s| s == "read") {
            roles.push("pat-read".to_owned());
        }
        if raw_scopes.iter().any(|s| s == "write") {
            roles.push("pat-write".to_owned());
            has_pat_write = true;
        }
        if raw_scopes.iter().any(|s| s == "admin")
            && Self::has_active_admin_grant(&conn, &user.id).await
        {
            roles.push("Admin".to_owned());
            roles.push("Tutorial.API".to_owned());
        }
        for s in &raw_scopes {
            if s == "Tutorial.PreRelease" && !roles.contains(s) {
                roles.push(s.clone());
            }
        }

        // Fire-and-forget LASTUSEDAT update so auth latency isn't impacted.
        let pool_bg = self.pool.clone();
        let pat_id_bg = pat_id.clone();
        tokio::spawn(async move {
            match pool_bg.get().await {
                Ok(bg_conn) => {
                    let upd = format!(
                        r#"UPDATE "{P}_PATS" SET "LASTUSEDAT" = CURRENT_UTCTIMESTAMP WHERE "ID" = ?"#
                    );
                    if let Err(err) =
                        exec_dml_params(&bg_conn, &upd, vec![HdbValue::STRING(pat_id_bg.clone())])
                            .await
                    {
                        tracing::warn!(pat_id = %pat_id_bg, error = %err, "PAT LASTUSEDAT update failed");
                    }
                }
                Err(err) => {
                    tracing::warn!(pat_id = %pat_id_bg, error = %err, "PAT LASTUSEDAT pool checkout failed");
                }
            }
        });

        let has_prerelease = has_prerelease_scope(&roles);
        Ok(PatValidationResult {
            pat_id,
            user: ResolvedUser {
                db_user_id: user.id.clone(),
                sap_id: user.sap_id.clone(),
                email: user.email.clone(),
                display_name: user.computed_display_name(),
                scopes: roles,
                xsappname: None,
                is_pat: true,
                has_pat_write,
                has_prerelease,
                raw_actor_token: None,
            },
        })
    }

    async fn resolve_jwt_user(
        &self,
        claims: &JwtPrincipalClaims,
    ) -> Result<ResolvedUser, McpDbError> {
        let conn = self.pool.get().await?;
        let mut found: Option<DbUserRow> = None;

        // Tier 1: (ISSUER, SUBJECT) in UserIdentities
        if !claims.issuer.is_empty() && !claims.subject.is_empty() {
            let link_sql = format!(
                r#"SELECT TOP 1 "USER_ID" FROM "{P}_USERIDENTITIES" WHERE "ISSUER" = ? AND "SUBJECT" = ?"#
            );
            let mut rs = exec_query_params(
                &conn,
                &link_sql,
                vec![
                    HdbValue::STRING(claims.issuer.clone()),
                    HdbValue::STRING(claims.subject.clone()),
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

        // Tier 2: canonical sapId fast-path ONLY for verified XSUAA `sap.default` principals
        // whose raw `user_uuid` matches `^[CIDPS][0-9]{5,12}$` (#3306; never `user_name` or email).
        if found.is_none()
            && let Some(sap_id) = tier2_sap_id_for_principal(claims)
        {
            found = Self::load_active_user_by_sap_id(&conn, sap_id).await?;
        }

        let user =
            found.ok_or_else(|| McpDbError::Unauthorized("unable to resolve user".into()))?;
        let effective_scopes = sanitize_jwt_scopes(claims);
        let has_prerelease =
            has_local_prerelease_scope(&effective_scopes, claims.xsappname.as_deref(), false);

        Ok(ResolvedUser {
            db_user_id: user.id.clone(),
            sap_id: user.sap_id.clone(),
            email: user.email.clone().or_else(|| claims.email.clone()),
            display_name: user.computed_display_name(),
            scopes: effective_scopes,
            xsappname: claims.xsappname.clone(),
            is_pat: false,
            has_pat_write: false,
            has_prerelease,
            raw_actor_token: claims.raw_token.clone(),
        })
    }

    async fn tutorial_visible_to(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<bool, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(false);
        }
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"SELECT "STATUS", "VISIBILITY" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ?"#
        );
        let mut rs = exec_query_params(&conn, &sql, vec![HdbValue::STRING(lc)]).await?;
        let mut rows: Vec<(Option<String>, Option<String>)> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let status = next_opt_string(&mut iter).await?;
            let vis = next_opt_string(&mut iter).await?;
            rows.push((status, vis));
        }
        let Some((status, vis)) = rows
            .iter()
            .find(|(s, _)| s.as_deref() != Some("INACTIVE"))
            .or_else(|| rows.first())
        else {
            return Ok(false);
        };
        if status.as_deref() == Some("INACTIVE") {
            return Ok(false);
        }
        if vis.as_deref() == Some("ROLE_GATED") && !has_prerelease {
            return Ok(false);
        }
        Ok(true)
    }

    async fn get_my_tutorials(
        &self,
        user_id: &str,
        status: &str,
        limit: usize,
    ) -> Result<Vec<MyTutorialItem>, McpDbError> {
        let conn = self.pool.get().await?;
        let rec_sql = format!(
            r#"SELECT "TASKLEGACYID", "STATUS", "MODIFIEDAT", "COMPLETIONDATE", "TITLESNAPSHOT", "ATTEMPTNUMBER" FROM "{P}_TASKRECORDS" WHERE "USER_ID" = ? AND "TASKTYPE" = 'TUTORIAL'"#
        );
        let mut rs =
            exec_query_params(&conn, &rec_sql, vec![HdbValue::STRING(user_id.to_owned())]).await?;

        struct RecRow {
            legacy_id: i32,
            status: String,
            modified_at: Option<String>,
            completion_date: Option<String>,
            title_snapshot: Option<String>,
            attempt_number: Option<i32>,
        }
        let mut recs = Vec::new();
        let mut legacy_ids: HashSet<i32> = HashSet::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(lid) = next_opt_i32(&mut iter).await? else {
                continue;
            };
            let st = next_opt_string(&mut iter).await?.unwrap_or_default();
            let modified_at = next_opt_string(&mut iter).await?;
            let completion_date = next_opt_string(&mut iter).await?;
            let title_snapshot = next_opt_string(&mut iter).await?;
            let attempt_number = next_opt_i32(&mut iter).await?;
            legacy_ids.insert(lid);
            recs.push(RecRow {
                legacy_id: lid,
                status: st,
                modified_at,
                completion_date,
                title_snapshot,
                attempt_number,
            });
        }
        drop(rs);

        if recs.is_empty() {
            return Ok(Vec::new());
        }

        let lid_vec: Vec<i32> = legacy_ids.into_iter().collect();
        let mut tut_by_lid: HashMap<i32, (String, String)> = HashMap::new();
        for chunk in lid_vec.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let tut_sql = format!(
                r#"SELECT "LEGACYID", "SLUG", "TITLE" FROM "{P}_TUTORIALS" WHERE "LEGACYID" IN ({ph}) AND ("STATUS" IS NULL OR "STATUS" != 'INACTIVE')"#
            );
            let params: Vec<HdbValue<'_>> = chunk.iter().map(|&id| HdbValue::INT(id)).collect();
            let mut rs = exec_query_params(&conn, &tut_sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let lid = next_opt_i32(&mut iter).await?;
                let slug = next_opt_string(&mut iter).await?;
                let title = next_opt_string(&mut iter).await?.unwrap_or_default();
                if let (Some(lid), Some(slug)) = (lid, slug) {
                    tut_by_lid.insert(lid, (slug.to_lowercase(), title));
                }
            }
        }

        let mut in_progress: Vec<MyTutorialItem> = Vec::new();
        let mut completed_raw: Vec<(String, Option<String>)> = Vec::new();

        for r in recs {
            let Some((slug, title)) = tut_by_lid.get(&r.legacy_id) else {
                continue;
            };
            if r.status == "COMPLETED" || r.status == "SUPERSEDED" {
                completed_raw.push((slug.clone(), r.completion_date.or(r.modified_at)));
            } else if r.status == "IN_PROGRESS" {
                in_progress.push(MyTutorialItem {
                    slug: slug.clone(),
                    title: Some(if !title.is_empty() {
                        title.clone()
                    } else {
                        r.title_snapshot.unwrap_or_else(|| slug.clone())
                    }),
                    status: "in_progress".to_owned(),
                    last_activity_at: r.modified_at,
                    attempt_number: Some(r.attempt_number.unwrap_or(1)),
                });
            }
        }

        in_progress.sort_by(|a, b| b.last_activity_at.cmp(&a.last_activity_at));
        completed_raw.sort_by(|a, b| b.1.cmp(&a.1));

        let mut seen = HashSet::new();
        let mut completed = Vec::new();
        for (slug, _) in completed_raw {
            if seen.insert(slug.clone()) {
                completed.push(MyTutorialItem {
                    slug,
                    title: None,
                    status: "completed".to_owned(),
                    last_activity_at: None,
                    attempt_number: None,
                });
            }
        }

        let mut all = Vec::with_capacity(in_progress.len() + completed.len());
        all.extend(in_progress);
        all.extend(completed);

        let filtered: Vec<MyTutorialItem> = if status == "all" {
            all
        } else {
            all.into_iter().filter(|r| r.status == status).collect()
        };
        Ok(filtered.into_iter().take(limit).collect())
    }

    async fn get_my_missions(
        &self,
        user_id: &str,
        status: &str,
        limit: usize,
    ) -> Result<Vec<MyMissionItem>, McpDbError> {
        if status != "all" && status != "completed" {
            return Ok(Vec::new());
        }
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"SELECT DISTINCT m."SLUG" FROM "{P}_TASKRECORDS" r JOIN "{P}_MISSIONS" m ON m."LEGACYID" = r."TASKLEGACYID" WHERE r."USER_ID" = ? AND r."TASKTYPE" = 'MISSION' AND r."STATUS" IN ('COMPLETED', 'SUPERSEDED') AND m."SLUG" IS NOT NULL LIMIT ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &sql,
            vec![
                HdbValue::STRING(user_id.to_owned()),
                HdbValue::INT(limit as i32),
            ],
        )
        .await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            if let Some(slug) = next_opt_string(&mut row.into_iter()).await? {
                out.push(MyMissionItem {
                    slug: slug.to_lowercase(),
                    title: None,
                    status: "completed".to_owned(),
                    completed_count: None,
                    total_count: None,
                    next_tutorial_slug: None,
                });
            }
        }
        Ok(out)
    }

    async fn get_my_events(
        &self,
        user_id: &str,
        when: &str,
        limit: usize,
    ) -> Result<Vec<MyEventItem>, McpDbError> {
        let conn = self.pool.get().await?;
        let reg_sql =
            format!(r#"SELECT "EVENT_ID" FROM "{P}_EVENTREGISTRATIONS" WHERE "USER_ID" = ?"#);
        let mut rs =
            exec_query_params(&conn, &reg_sql, vec![HdbValue::STRING(user_id.to_owned())]).await?;
        let mut registered_ids: HashSet<String> = HashSet::new();
        while let Some(row) = rs.next_row().await? {
            if let Some(eid) = next_opt_string(&mut row.into_iter()).await? {
                registered_ids.insert(eid);
            }
        }
        drop(rs);

        let mut rs = match when {
            "upcoming" => {
                let sql = format!(
                    r#"SELECT TOP {limit} "ID", "LEGACYID", "NAME", "EVENTTYPE", "STARTDATE", "ENDDATE" FROM "{P}_EVENTS" WHERE "STARTDATE" >= CURRENT_UTCTIMESTAMP ORDER BY "STARTDATE" ASC"#
                );
                conn.connection().query(&sql).await?
            }
            "past" => {
                let sql = format!(
                    r#"SELECT TOP {limit} "ID", "LEGACYID", "NAME", "EVENTTYPE", "STARTDATE", "ENDDATE" FROM "{P}_EVENTS" WHERE "ENDDATE" < CURRENT_UTCTIMESTAMP ORDER BY "STARTDATE" DESC"#
                );
                conn.connection().query(&sql).await?
            }
            "registered" => {
                if registered_ids.is_empty() {
                    return Ok(Vec::new());
                }
                let ids: Vec<String> = registered_ids
                    .iter()
                    .take(SQL_CHUNK_SIZE)
                    .cloned()
                    .collect();
                let ph = placeholders(ids.len());
                let sql = format!(
                    r#"SELECT TOP {limit} "ID", "LEGACYID", "NAME", "EVENTTYPE", "STARTDATE", "ENDDATE" FROM "{P}_EVENTS" WHERE "ID" IN ({ph}) ORDER BY "STARTDATE" DESC"#
                );
                let params = ids.into_iter().map(HdbValue::STRING).collect();
                exec_query_params(&conn, &sql, params).await?
            }
            _ => return Ok(Vec::new()),
        };

        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?.unwrap_or_default();
            let legacy_id = next_opt_i32(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?.unwrap_or_default();
            let event_type = next_opt_string(&mut iter).await?;
            let start_date = next_opt_string(&mut iter).await?;
            let end_date = next_opt_string(&mut iter).await?;
            out.push(MyEventItem {
                slug: legacy_id.map(|n| n.to_string()),
                name,
                event_type,
                start_date,
                end_date,
                registered: registered_ids.contains(&id),
            });
        }
        Ok(out)
    }

    async fn get_my_completed_steps(
        &self,
        user_id: &str,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<CompletedStepsResult, McpDbError> {
        let lc = slug.trim().to_lowercase();
        let conn = self.pool.get().await?;
        let tut_sql = format!(
            r#"SELECT TOP 1 "ID", "STATUS", "VISIBILITY" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ?"#
        );
        let mut rs = exec_query_params(&conn, &tut_sql, vec![HdbValue::STRING(lc.clone())]).await?;
        let Some(row) = rs.next_row().await? else {
            return Err(McpDbError::NotFound(format!("tutorial not found: {slug}")));
        };
        let mut iter = row.into_iter();
        let tut_id = next_opt_string(&mut iter)
            .await?
            .ok_or_else(|| McpDbError::NotFound(format!("tutorial not found: {slug}")))?;
        let status = next_opt_string(&mut iter).await?;
        let vis = next_opt_string(&mut iter).await?;
        drop(rs);

        if status.as_deref() == Some("INACTIVE")
            || (vis.as_deref() == Some("ROLE_GATED") && !has_prerelease)
        {
            return Err(McpDbError::NotFound(format!("tutorial not found: {slug}")));
        }

        let steps_sql =
            format!(r#"SELECT "LEGACYID", "STEPORDER" FROM "{P}_STEPS" WHERE "TUTORIAL_ID" = ?"#);
        let mut rs = exec_query_params(&conn, &steps_sql, vec![HdbValue::STRING(tut_id)]).await?;
        let mut step_by_lid: HashMap<i32, i32> = HashMap::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let lid = next_opt_i32(&mut iter).await?;
            let order = next_opt_i32(&mut iter).await?;
            if let (Some(lid), Some(order)) = (lid, order) {
                step_by_lid.insert(lid, order);
            }
        }
        drop(rs);

        if step_by_lid.is_empty() {
            return Ok(CompletedStepsResult {
                slug: lc,
                completed_steps: Vec::new(),
                attempt_number: 1,
                last_activity_at: None,
            });
        }

        let lids: Vec<i32> = step_by_lid.keys().copied().collect();
        let mut completed_steps = Vec::new();
        let mut max_attempt = 1i32;
        let mut last_activity_at: Option<String> = None;

        for chunk in lids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let rec_sql = format!(
                r#"SELECT "TASKLEGACYID", "ATTEMPTNUMBER", "MODIFIEDAT", "COMPLETIONDATE" FROM "{P}_TASKRECORDS" WHERE "USER_ID" = ? AND "TASKTYPE" = 'STEP' AND "STATUS" = 'COMPLETED' AND "TASKLEGACYID" IN ({ph})"#
            );
            let mut params = Vec::with_capacity(chunk.len() + 1);
            params.push(HdbValue::STRING(user_id.to_owned()));
            for &lid in chunk {
                params.push(HdbValue::INT(lid));
            }
            let mut rs = exec_query_params(&conn, &rec_sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let lid = next_opt_i32(&mut iter).await?;
                let attempt = next_opt_i32(&mut iter).await?;
                let modified_at = next_opt_string(&mut iter).await?;
                let completion_date = next_opt_string(&mut iter).await?;
                if let Some(lid) = lid
                    && let Some(&order) = step_by_lid.get(&lid)
                {
                    completed_steps.push(order);
                }
                if let Some(att) = attempt {
                    max_attempt = max_attempt.max(att);
                }
                let ts = modified_at.or(completion_date);
                if let Some(t) = ts {
                    let is_newer = match last_activity_at.as_deref() {
                        None => true,
                        Some(prev) => t.as_str() > prev,
                    };
                    if is_newer {
                        last_activity_at = Some(t);
                    }
                }
            }
        }

        completed_steps.sort_unstable();
        Ok(CompletedStepsResult {
            slug: lc,
            completed_steps,
            attempt_number: max_attempt,
            last_activity_at,
        })
    }

    async fn load_tutorial_blob(
        &self,
        slug: &str,
        format: &str,
        has_prerelease: bool,
    ) -> Result<Option<TutorialContentBlob>, McpDbError> {
        let blob_col = match format {
            "markdown" => "SOURCECONTENT",
            "html" => "CONTENT",
            other => {
                return Err(McpDbError::BadRequest(format!(
                    "format must be 'markdown' or 'html', got {other:?}"
                )));
            }
        };

        let lc = slug.trim().to_lowercase();
        if !self.tutorial_visible_to(&lc, has_prerelease).await? {
            return Ok(None);
        }

        let conn = self.pool.get().await?;

        // 1. Try mutable ContentCurrent first (metadata + dedicated single-column BLOB read).
        let cur_ver_sql =
            format!(r#"SELECT TOP 1 "SOURCEVERSION" FROM "{P}_CONTENTCURRENT" WHERE "SLUG" = ?"#);
        let cur_ver = match exec_query_params(
            &conn,
            &cur_ver_sql,
            vec![HdbValue::STRING(lc.clone())],
        )
        .await
        {
            Ok(mut rs) => match rs.next_row().await? {
                Some(row) => next_opt_i32(&mut row.into_iter()).await?,
                None => None,
            },
            Err(_) => None,
        };

        let mut resolved: Option<(i32, Vec<u8>)> = None;
        if let Some(ver) = cur_ver {
            let cur_blob_sql =
                format!(r#"SELECT TOP 1 "{blob_col}" FROM "{P}_CONTENTCURRENT" WHERE "SLUG" = ?"#);
            let mut rs =
                exec_query_params(&conn, &cur_blob_sql, vec![HdbValue::STRING(lc.clone())]).await?;
            if let Some(row) = rs.next_row().await?
                && let Some(val) = row.into_iter().next()
                && let Some(bytes) = hdb_value_to_opt_blob(val).await?
            {
                resolved = Some((ver, bytes));
            }
        }

        // 2. Fallback to versioned ContentFiles on active manifest (still zero cross-format fallback).
        if resolved.is_none()
            && let Some(active_ver) = Self::get_active_manifest_version(&conn).await?
        {
            let files_blob_sql = format!(
                r#"SELECT TOP 1 "{blob_col}" FROM "{P}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" = ?"#
            );
            let mut rs = exec_query_params(
                &conn,
                &files_blob_sql,
                vec![HdbValue::INT(active_ver), HdbValue::STRING(lc.clone())],
            )
            .await?;
            if let Some(row) = rs.next_row().await?
                && let Some(val) = row.into_iter().next()
                && let Some(bytes) = hdb_value_to_opt_blob(val).await?
            {
                resolved = Some((active_ver, bytes));
            }
        }

        let Some((version, gzipped_bytes)) = resolved else {
            return Ok(None);
        };

        let (repo_name, repo_branch) = Self::load_repo_provenance(&conn, &lc).await;
        Ok(Some(TutorialContentBlob {
            version,
            slug: lc,
            gzipped_bytes,
            repo_name,
            repo_branch,
        }))
    }

    async fn get_my_owned_tutorials(
        &self,
        user: &ResolvedUser,
        filter: &str,
        limit: usize,
    ) -> Result<Vec<OwnedTutorialItem>, McpDbError> {
        let conn = self.pool.get().await?;
        let owned_ids = Self::resolve_owned_tutorial_ids(&conn, user).await?;
        if owned_ids.is_empty() {
            return Ok(Vec::new());
        }

        let id_vec: Vec<String> = owned_ids.into_iter().collect();
        struct TutRow {
            id: String,
            slug: String,
            title: String,
            status: String,
            primary_tag: Option<String>,
        }
        let mut active_tuts = Vec::new();
        for chunk in id_vec.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT "ID", "SLUG", "TITLE", "PRIMARYTAG", "STATUS" FROM "{P}_TUTORIALS" WHERE "ID" IN ({ph}) AND ("STATUS" IS NULL OR ("STATUS" != 'INACTIVE' AND "STATUS" != 'DELETED'))"#
            );
            let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(&conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let Some(id) = next_opt_string(&mut iter).await? else {
                    continue;
                };
                let slug = next_opt_string(&mut iter)
                    .await?
                    .unwrap_or_default()
                    .to_lowercase();
                let title = next_opt_string(&mut iter).await?.unwrap_or_default();
                let primary_tag = next_opt_string(&mut iter).await?;
                let status = next_opt_string(&mut iter)
                    .await?
                    .unwrap_or_else(|| "ACTIVE".to_owned());
                active_tuts.push(TutRow {
                    id,
                    slug,
                    title,
                    status,
                    primary_tag,
                });
            }
        }
        if active_tuts.is_empty() {
            return Ok(Vec::new());
        }

        let active_ids: Vec<String> = active_tuts.iter().map(|t| t.id.clone()).collect();
        let mut reviewed_by_tid: HashMap<String, Option<String>> = HashMap::new();
        for chunk in active_ids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT "TUTORIAL_ID", "REVIEWEDDATE" FROM "{P}_TUTORIALMETA" WHERE "TUTORIAL_ID" IN ({ph})"#
            );
            let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(&conn, &sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                if let Some(tid) = next_opt_string(&mut iter).await? {
                    let rev = next_opt_string(&mut iter).await?;
                    reviewed_by_tid.insert(tid, rev);
                }
            }
        }

        let slugs: Vec<String> = active_tuts.iter().map(|t| t.slug.clone()).collect();
        let mut repo_by_slug: HashMap<String, String> = HashMap::new();
        for chunk in slugs.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sql = format!(
                r#"SELECT LOWER("SLUG"), "REPO" FROM "{P}_REPOCATALOG" WHERE LOWER("SLUG") IN ({ph})"#
            );
            let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
            if let Ok(mut rs) = exec_query_params(&conn, &sql, params).await {
                while let Ok(Some(row)) = rs.next_row().await {
                    let mut iter = row.into_iter();
                    let s = next_opt_string(&mut iter).await.ok().flatten();
                    let r = next_opt_string(&mut iter).await.ok().flatten();
                    if let (Some(s), Some(r)) = (s, r) {
                        repo_by_slug.insert(s, r);
                    }
                }
            }
        }

        let now = Utc::now();
        let mut shaped: Vec<OwnedTutorialItem> = active_tuts
            .into_iter()
            .map(|t| {
                let reviewed_date = reviewed_by_tid.get(&t.id).cloned().flatten();
                let (days_since_review, needs_review) =
                    compute_review_freshness(reviewed_date.as_deref(), now);
                OwnedTutorialItem {
                    id: t.id,
                    repository_name: repo_by_slug.get(&t.slug).cloned(),
                    slug: t.slug,
                    title: t.title,
                    status: t.status,
                    primary_tag: t.primary_tag,
                    reviewed_date,
                    days_since_review,
                    needs_review,
                }
            })
            .collect();

        if filter == "needs_review" {
            shaped.retain(|r| r.needs_review);
        }
        shaped.sort_by(|a, b| {
            b.needs_review
                .cmp(&a.needs_review)
                .then_with(|| a.slug.cmp(&b.slug))
        });
        Ok(shaped.into_iter().take(limit).collect())
    }

    async fn get_my_tutorial_feedback(
        &self,
        user: &ResolvedUser,
        slug: &str,
        limit: usize,
    ) -> Result<Vec<TutorialFeedbackItem>, McpDbError> {
        let lc = slug.trim().to_lowercase();
        let conn = self.pool.get().await?;
        let tut_sql =
            format!(r#"SELECT TOP 1 "ID", "SLUG" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ?"#);
        let mut rs = exec_query_params(&conn, &tut_sql, vec![HdbValue::STRING(lc)]).await?;
        let Some(row) = rs.next_row().await? else {
            return Err(McpDbError::NotFound(format!("tutorial not found: {slug}")));
        };
        let mut iter = row.into_iter();
        let tut_id = next_opt_string(&mut iter)
            .await?
            .ok_or_else(|| McpDbError::NotFound(format!("tutorial not found: {slug}")))?;
        let canonical_slug = next_opt_string(&mut iter).await?.unwrap_or_default();
        drop(rs);

        if !user.is_admin() {
            let owned_ids = Self::resolve_owned_tutorial_ids(&conn, user).await?;
            if !owned_ids.contains(&tut_id) {
                return Err(McpDbError::Forbidden(
                    "not the owner of this tutorial".into(),
                ));
            }
        }

        let fb_sql = format!(
            r#"SELECT TOP {limit} "ID", "TUTORIALSLUG", "SUBMITTEDAT", "NPSSCORE", "RATINGUSECASE", "RATINGRELEVANCE", "RATINGDURATION", "RATINGSTRUCTURE", "RATINGINTERESTING", "RATINGVISUALS", "COMMENT", "ISIRRELEVANT", "IRRELEVANTREASON" FROM "{P}_TUTORIALFEEDBACK" WHERE "TUTORIALSLUG" = ? ORDER BY "SUBMITTEDAT" DESC"#
        );
        let mut rs =
            exec_query_params(&conn, &fb_sql, vec![HdbValue::STRING(canonical_slug)]).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            out.push(TutorialFeedbackItem {
                id: next_opt_string(&mut iter).await?.unwrap_or_default(),
                tutorial_slug: next_opt_string(&mut iter).await?.unwrap_or_default(),
                submitted_at: next_opt_string(&mut iter).await?,
                nps_score: next_opt_i32(&mut iter).await?,
                rating_use_case: next_opt_i32(&mut iter).await?,
                rating_relevance: next_opt_i32(&mut iter).await?,
                rating_duration: next_opt_i32(&mut iter).await?,
                rating_structure: next_opt_i32(&mut iter).await?,
                rating_interesting: next_opt_i32(&mut iter).await?,
                rating_visuals: next_opt_i32(&mut iter).await?,
                comment: next_opt_string(&mut iter).await?,
                is_irrelevant: next_opt_bool(&mut iter).await?.unwrap_or(false),
                irrelevant_reason: next_opt_string(&mut iter).await?,
            });
        }
        Ok(out)
    }

    async fn check_slug_available(&self, slug: &str) -> Result<SlugAvailability, McpDbError> {
        let lc = slug.trim().to_lowercase();
        let conn = self.pool.get().await?;
        let sql = format!(r#"SELECT TOP 1 "ID" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ?"#);
        let mut rs = exec_query_params(&conn, &sql, vec![HdbValue::STRING(lc.clone())]).await?;
        let exists = rs.next_row().await?.is_some();
        Ok(SlugAvailability {
            slug: lc,
            available: !exists,
        })
    }

    async fn search_taxonomy_tags(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<TaxonomyTagItem>, McpDbError> {
        let q = query.trim().to_lowercase();
        let conn = self.pool.get().await?;
        let sql = format!(r#"SELECT TOP 5000 "NAME", "LABEL", "TITLEPATH" FROM "{P}_TAGS""#);
        let mut rs = conn.connection().query(&sql).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let name = next_opt_string(&mut iter).await?;
            let label = next_opt_string(&mut iter).await?;
            let title_path = next_opt_string(&mut iter).await?;
            let md_format = title_path
                .as_deref()
                .map(title_path_to_md_format)
                .filter(|s| !s.is_empty())
                .or_else(|| name.clone());
            let matched = q.is_empty()
                || name
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q))
                || label
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q))
                || title_path
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q))
                || md_format
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q));
            if matched {
                out.push(TaxonomyTagItem {
                    name,
                    label,
                    title_path,
                    md_format,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    async fn get_my_memories(
        &self,
        user_id: &str,
        category: Option<&str>,
    ) -> Result<MyMemoriesResult, McpDbError> {
        let conn = self.pool.get().await?;

        let mut feature_enabled = false;
        let mut implicit_capture_available = true;
        let mut max_memories = 100i32;

        let cfg_sql = format!(
            r#"SELECT TOP 1 "MEMORYENABLED", "MEMORYIMPLICITCAPTUREENABLED", "MAXMEMORIESPERUSER" FROM "{P}_CHATSETTINGS""#
        );
        if let Ok(mut rs) = conn.connection().query(&cfg_sql).await
            && let Ok(Some(row)) = rs.next_row().await
        {
            let mut iter = row.into_iter();
            feature_enabled = next_opt_bool(&mut iter).await?.unwrap_or(false);
            implicit_capture_available = next_opt_bool(&mut iter).await?.unwrap_or(true);
            max_memories = next_opt_i32(&mut iter).await?.unwrap_or(100).clamp(10, 250);
        }

        let mut memory_enabled = true;
        let mut auto_capture_enabled = false;
        let set_sql = format!(
            r#"SELECT TOP 1 "MEMORYENABLED", "AUTOCAPTUREENABLED" FROM "{P}_DEVELOPERMEMORYSETTINGS" WHERE "USER_ID" = ?"#
        );
        if let Ok(mut rs) =
            exec_query_params(&conn, &set_sql, vec![HdbValue::STRING(user_id.to_owned())]).await
            && let Ok(Some(row)) = rs.next_row().await
        {
            let mut iter = row.into_iter();
            memory_enabled = next_opt_bool(&mut iter).await?.unwrap_or(true);
            auto_capture_enabled = next_opt_bool(&mut iter).await?.unwrap_or(false);
        }

        let (mem_sql, mem_params) = if let Some(cat) = category.filter(|c| !c.is_empty()) {
            (
                format!(
                    r#"SELECT m."ID", m."CATEGORY", m."CONTENT", m."SOURCE", m."REVISION", m."LASTCONFIRMEDAT", m."CREATEDAT", m."MODIFIEDAT", c."SLUG", c."NAME" FROM "{P}_DEVELOPERMEMORIES" m LEFT JOIN "{P}_CONCEPTS" c ON c."ID" = m."CONCEPT_ID" WHERE m."USER_ID" = ? AND m."STATUS" = 'ACTIVE' AND m."CATEGORY" = ? ORDER BY m."CREATEDAT" ASC, m."ID" ASC"#
                ),
                vec![
                    HdbValue::STRING(user_id.to_owned()),
                    HdbValue::STRING(cat.to_owned()),
                ],
            )
        } else {
            (
                format!(
                    r#"SELECT m."ID", m."CATEGORY", m."CONTENT", m."SOURCE", m."REVISION", m."LASTCONFIRMEDAT", m."CREATEDAT", m."MODIFIEDAT", c."SLUG", c."NAME" FROM "{P}_DEVELOPERMEMORIES" m LEFT JOIN "{P}_CONCEPTS" c ON c."ID" = m."CONCEPT_ID" WHERE m."USER_ID" = ? AND m."STATUS" = 'ACTIVE' ORDER BY m."CREATEDAT" ASC, m."ID" ASC"#
                ),
                vec![HdbValue::STRING(user_id.to_owned())],
            )
        };

        let mut rs = exec_query_params(&conn, &mem_sql, mem_params).await?;
        let mut items = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            items.push(DeveloperMemoryItem {
                id: next_opt_string(&mut iter).await?.unwrap_or_default(),
                category: next_opt_string(&mut iter).await?.unwrap_or_default(),
                content: next_opt_string(&mut iter).await?.unwrap_or_default(),
                source: next_opt_string(&mut iter).await?.unwrap_or_default(),
                revision: next_opt_i32(&mut iter).await?.unwrap_or(1),
                last_confirmed_at: next_opt_string(&mut iter).await?,
                created_at: next_opt_string(&mut iter).await?,
                modified_at: next_opt_string(&mut iter).await?,
                concept_slug: next_opt_string(&mut iter).await?,
                concept_name: next_opt_string(&mut iter).await?,
            });
        }

        items.sort_by(|a, b| {
            memory_category_order(&a.category)
                .cmp(&memory_category_order(&b.category))
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(MyMemoriesResult {
            feature_enabled,
            implicit_capture_available,
            memory_enabled,
            auto_capture_enabled,
            max_memories,
            count: items.len() as i32,
            items,
        })
    }

    async fn search_tutorials(
        &self,
        query: Option<&str>,
        tags: &[String],
        experience: Option<&str>,
        limit: usize,
        has_prerelease: bool,
    ) -> Result<Vec<SearchTutorialHit>, McpDbError> {
        let conn = self.pool.get().await?;
        let mut clauses = vec![visibility_clause(has_prerelease, "")];
        let mut params: Vec<HdbValue<'_>> = Vec::new();

        let clamped_tags: Vec<&String> = tags.iter().take(50).collect();
        if !clamped_tags.is_empty() {
            let ph = placeholders(clamped_tags.len());
            clauses.push(format!(r#""PRIMARYTAG" IN ({ph})"#));
            for t in clamped_tags {
                params.push(HdbValue::STRING(t.clone()));
            }
        }
        if let Some(exp) = experience.map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push(r#"LOWER("EXPERIENCETAG") = ?"#.to_owned());
            params.push(HdbValue::STRING(exp.to_lowercase()));
        }
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let like = format!("%{}%", q.to_lowercase());
            clauses.push(
                r#"(LOWER("TITLE") LIKE ? OR LOWER("SLUG") LIKE ? OR LOWER("PRIMARYTAG") LIKE ? OR LOWER(TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 2000))) LIKE ?)"#
                    .to_owned(),
            );
            for _ in 0..4 {
                params.push(HdbValue::STRING(like.clone()));
            }
        }

        let sql = format!(
            r#"SELECT TOP {limit} "SLUG", "TITLE", TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 240)), "PRIMARYTAG" FROM "{P}_TUTORIALS" WHERE {} ORDER BY "SLUG" ASC"#,
            clauses.join(" AND ")
        );
        let mut rs = exec_query_params(&conn, &sql, params).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let slug = next_opt_string(&mut iter)
                .await?
                .unwrap_or_default()
                .to_lowercase();
            let title = next_opt_string(&mut iter).await?.unwrap_or_default();
            let snippet = next_opt_string(&mut iter).await?.unwrap_or_default();
            let primary_tag = next_opt_string(&mut iter).await?;
            out.push(SearchTutorialHit {
                slug,
                title,
                snippet,
                tags: primary_tag.into_iter().collect(),
            });
        }
        Ok(out)
    }

    async fn list_missions(
        &self,
        tags: &[String],
        limit: usize,
    ) -> Result<Vec<MissionListItem>, McpDbError> {
        let conn = self.pool.get().await?;
        let mut clauses = vec![r#""PUBLISHED" = TRUE"#.to_owned()];
        let mut params: Vec<HdbValue<'_>> = Vec::new();
        let clamped_tags: Vec<&String> = tags.iter().take(50).collect();
        if !clamped_tags.is_empty() {
            let ph = placeholders(clamped_tags.len());
            clauses.push(format!(r#""PRIMARYTAG" IN ({ph})"#));
            for t in clamped_tags {
                params.push(HdbValue::STRING(t.clone()));
            }
        }

        let sql = format!(
            r#"SELECT TOP {limit} "ID", "SLUG", "TITLE", TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 2000)) FROM "{P}_MISSIONS" WHERE {} ORDER BY "TITLE" ASC"#,
            clauses.join(" AND ")
        );
        let mut rs = exec_query_params(&conn, &sql, params).await?;
        let mut missions: Vec<(String, String, String, String)> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let slug = next_opt_string(&mut iter)
                .await?
                .unwrap_or_default()
                .to_lowercase();
            let title = next_opt_string(&mut iter).await?.unwrap_or_default();
            let desc = next_opt_string(&mut iter).await?.unwrap_or_default();
            missions.push((id, slug, title, desc));
        }
        drop(rs);

        if missions.is_empty() {
            return Ok(Vec::new());
        }

        let mission_ids: Vec<String> = missions.iter().map(|m| m.0.clone()).collect();
        let mut counts: HashMap<String, i32> = HashMap::new();
        for chunk in mission_ids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let cnt_sql = format!(
                r#"SELECT p."MISSION_ID", COUNT(*) FROM "{P}_COMPLETIONPATHS" p JOIN "{P}_COMPLETIONPATHITEMS" i ON i."PATH_ID" = p."ID" WHERE p."MISSION_ID" IN ({ph}) AND i."TASKTYPE" = 'TUTORIAL' GROUP BY p."MISSION_ID""#
            );
            let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(&conn, &cnt_sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let mid = next_opt_string(&mut iter).await?;
                let cnt = next_opt_i32(&mut iter).await?.unwrap_or(0);
                if let Some(mid) = mid {
                    counts.insert(mid, cnt);
                }
            }
        }

        Ok(missions
            .into_iter()
            .map(|(id, slug, title, description)| MissionListItem {
                slug,
                title,
                description,
                tutorial_count: counts.get(&id).copied().unwrap_or(0),
            })
            .collect())
    }

    async fn get_mission(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<Option<MissionDetail>, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(None);
        }
        let conn = self.pool.get().await?;
        let m_sql = format!(
            r#"SELECT TOP 1 "ID", "SLUG", "TITLE", TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 2000)) FROM "{P}_MISSIONS" WHERE LOWER("SLUG") = ? AND "PUBLISHED" = TRUE"#
        );
        let mut rs = exec_query_params(&conn, &m_sql, vec![HdbValue::STRING(lc)]).await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(None);
        };
        let mut iter = row.into_iter();
        let Some(mid) = next_opt_string(&mut iter).await? else {
            return Ok(None);
        };
        let m_slug = next_opt_string(&mut iter)
            .await?
            .unwrap_or_default()
            .to_lowercase();
        let m_title = next_opt_string(&mut iter).await?.unwrap_or_default();
        let m_desc = next_opt_string(&mut iter).await?.unwrap_or_default();
        drop(rs);

        let vis = visibility_clause(has_prerelease, "t.");
        let items_sql = format!(
            r#"SELECT t."SLUG", t."TITLE", i."ITEMORDER" FROM "{P}_COMPLETIONPATHS" p JOIN "{P}_COMPLETIONPATHITEMS" i ON i."PATH_ID" = p."ID" JOIN "{P}_TUTORIALS" t ON t."ID" = i."TUTORIAL_ID" WHERE p."MISSION_ID" = ? AND i."TASKTYPE" = 'TUTORIAL' AND {vis} ORDER BY i."ITEMORDER" ASC"#
        );
        let mut rs = exec_query_params(&conn, &items_sql, vec![HdbValue::STRING(mid)]).await?;
        let mut tutorials = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let t_slug = next_opt_string(&mut iter)
                .await?
                .unwrap_or_default()
                .to_lowercase();
            let t_title = next_opt_string(&mut iter).await?.unwrap_or_default();
            let order = next_opt_i32(&mut iter).await?.unwrap_or(0);
            tutorials.push(MissionTutorialEntry {
                slug: t_slug,
                title: t_title,
                order,
            });
        }

        Ok(Some(MissionDetail {
            slug: m_slug,
            title: m_title,
            description: m_desc,
            tutorials,
        }))
    }

    async fn get_tutorial(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<Option<TutorialSummary>, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(None);
        }
        let conn = self.pool.get().await?;
        let vis = visibility_clause(has_prerelease, "");
        let tut_sql = format!(
            r#"SELECT TOP 1 "ID", "SLUG", "TITLE", TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 2000)), "PRIMARYTAG" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ? AND "STATUS" = 'ACTIVE' AND {vis}"#
        );
        let mut rs = exec_query_params(&conn, &tut_sql, vec![HdbValue::STRING(lc)]).await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(None);
        };
        let mut iter = row.into_iter();
        let Some(tid) = next_opt_string(&mut iter).await? else {
            return Ok(None);
        };
        let t_slug = next_opt_string(&mut iter)
            .await?
            .unwrap_or_default()
            .to_lowercase();
        let title = next_opt_string(&mut iter).await?.unwrap_or_default();
        let description = next_opt_string(&mut iter).await?.unwrap_or_default();
        let primary_tag = next_opt_string(&mut iter).await?;
        drop(rs);

        let steps_sql = format!(
            r#"SELECT "STEPORDER", "TITLE" FROM "{P}_STEPS" WHERE "TUTORIAL_ID" = ? AND "STATUS" = 'ACTIVE' ORDER BY "STEPORDER" ASC"#
        );
        let mut rs = exec_query_params(&conn, &steps_sql, vec![HdbValue::STRING(tid)]).await?;
        let mut steps = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let number = next_opt_i32(&mut iter).await?.unwrap_or(0);
            let st_title = next_opt_string(&mut iter).await?.unwrap_or_default();
            steps.push(TutorialStepSummary {
                number,
                title: st_title,
            });
        }

        Ok(Some(TutorialSummary {
            slug: t_slug,
            title,
            description,
            tags: primary_tag.into_iter().collect(),
            steps,
        }))
    }

    async fn search_events(
        &self,
        query: Option<&str>,
        event_type: Option<&str>,
        region: Option<&str>,
        upcoming_only: bool,
        limit: usize,
    ) -> Result<Vec<CommunityEventHit>, McpDbError> {
        let conn = self.pool.get().await?;
        let mut clauses = vec!["1 = 1".to_owned()];
        let mut params: Vec<HdbValue<'_>> = Vec::new();

        if upcoming_only {
            let today = Utc::now().format("%Y-%m-%d").to_string();
            clauses
                .push(r#"("ENDDATE" >= ? OR ("ENDDATE" IS NULL AND "STARTDATE" >= ?))"#.to_owned());
            params.push(HdbValue::STRING(today.clone()));
            params.push(HdbValue::STRING(today));
        }
        if let Some(et) = event_type.map(|s| s.trim().to_lowercase()).filter(|s| {
            matches!(
                s.as_str(),
                "codejam" | "teched" | "devtoberfest" | "usergroup"
            )
        }) {
            clauses.push(r#""EVENTTYPE" = ?"#.to_owned());
            params.push(HdbValue::STRING(et));
        }
        let reg = region
            .map(|s| s.trim().to_uppercase())
            .unwrap_or_else(|| "ALL".to_owned());
        if reg == "VIRTUAL" {
            clauses.push(r#""VIRTUALORINPERSON" = 'virtual'"#.to_owned());
        } else if reg != "ALL" && matches!(reg.as_str(), "AMERICAS" | "EMEA" | "APJ") {
            clauses.push(r#""REGION" = ?"#.to_owned());
            params.push(HdbValue::STRING(reg));
        }
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let like = format!("%{}%", q.to_lowercase());
            clauses.push(
                r#"(LOWER("TITLE") LIKE ? OR LOWER(TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 2000))) LIKE ?)"#
                    .to_owned(),
            );
            params.push(HdbValue::STRING(like.clone()));
            params.push(HdbValue::STRING(like));
        }

        let sql = format!(
            r#"SELECT TOP {limit} "SLUG", "TITLE", "EVENTTYPE", TO_NVARCHAR(SUBSTRING("DESCRIPTION", 1, 2000)), "LOCATION", "REGION", "VIRTUALORINPERSON", "STARTDATE", "ENDDATE", "URL" FROM "{P_EXT}_COMMUNITYEVENTS" WHERE {} ORDER BY "STARTDATE" ASC"#,
            clauses.join(" AND ")
        );
        let mut rs = exec_query_params(&conn, &sql, params).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let slug = next_opt_string(&mut iter).await?.unwrap_or_default();
            let title = next_opt_string(&mut iter).await?.unwrap_or_default();
            let event_type = next_opt_string(&mut iter).await?.unwrap_or_default();
            let description = next_opt_string(&mut iter).await?.unwrap_or_default();
            let location = next_opt_string(&mut iter).await?.unwrap_or_default();
            let region = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| "UNKNOWN".to_owned());
            let vip = next_opt_string(&mut iter).await?.unwrap_or_default();
            let start_date = next_opt_string(&mut iter).await?;
            let end_date = next_opt_string(&mut iter).await?;
            let url = next_opt_string(&mut iter).await?;
            out.push(CommunityEventHit {
                slug,
                title,
                event_type,
                description,
                location,
                region,
                is_virtual: vip == "virtual",
                start_date,
                end_date,
                url,
            });
        }
        Ok(out)
    }

    async fn search_teched(
        &self,
        query: Option<&str>,
        venue: Option<&str>,
        track: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TechEdSessionHit>, McpDbError> {
        let q = query.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let v = venue.map(|s| s.trim().to_uppercase()).unwrap_or_default();
        if !v.is_empty() && v != "BERLIN" && v != "VIRTUAL" {
            return Ok(Vec::new());
        }
        let tr = track.map(|s| s.trim().to_lowercase()).unwrap_or_default();

        let conn = self.pool.get().await?;
        let tr_sql = format!(r#"SELECT "ID", "SLUG", "NAME" FROM "{P_EXT}_TECHEDTRACKS""#);
        let mut rs = conn.connection().query(&tr_sql).await?;
        let mut track_slug_by_id: HashMap<String, String> = HashMap::new();
        let mut matched_track_ids: Vec<String> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let slug = next_opt_string(&mut iter).await?.unwrap_or_default();
            let name = next_opt_string(&mut iter).await?.unwrap_or_default();
            if !tr.is_empty()
                && (slug.eq_ignore_ascii_case(&tr) || name.to_lowercase().contains(&tr))
            {
                matched_track_ids.push(id.clone());
            }
            track_slug_by_id.insert(id, slug);
        }
        drop(rs);

        if !tr.is_empty() && matched_track_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut clauses = vec!["1 = 1".to_owned()];
        let mut params: Vec<HdbValue<'_>> = Vec::new();
        if !v.is_empty() {
            clauses.push(r#""VENUE" = ?"#.to_owned());
            params.push(HdbValue::STRING(v));
        }
        if !matched_track_ids.is_empty() {
            let ph = placeholders(matched_track_ids.len());
            clauses.push(format!(r#""TRACK_ID" IN ({ph})"#));
            for tid in matched_track_ids {
                params.push(HdbValue::STRING(tid));
            }
        }
        let top_clause = if q.is_empty() {
            format!("TOP {limit} ")
        } else {
            String::new()
        };
        let sess_sql = format!(
            r#"SELECT {top_clause}"ID", "SLUG", "TITLE", "VENUE", "TRACK_ID", "SCHEDULEDSTART", "ROOM", "URL" FROM "{P_EXT}_TECHEDSESSIONS" WHERE {} ORDER BY "SCHEDULEDSTART" ASC"#,
            clauses.join(" AND ")
        );
        let mut rs = exec_query_params(&conn, &sess_sql, params).await?;

        struct SessMeta {
            id: String,
            slug: String,
            title: String,
            venue: String,
            track_id: Option<String>,
            scheduled_start: Option<String>,
            room: Option<String>,
            url: Option<String>,
        }
        let mut candidates = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            candidates.push(SessMeta {
                id,
                slug: next_opt_string(&mut iter).await?.unwrap_or_default(),
                title: next_opt_string(&mut iter).await?.unwrap_or_default(),
                venue: next_opt_string(&mut iter).await?.unwrap_or_default(),
                track_id: next_opt_string(&mut iter).await?,
                scheduled_start: next_opt_string(&mut iter).await?,
                room: next_opt_string(&mut iter).await?,
                url: next_opt_string(&mut iter).await?,
            });
        }
        drop(rs);
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        // Dedicated LOB-only query for `ABSTRACT` (NCLOB rule)
        let cand_ids: Vec<String> = candidates.iter().map(|c| c.id.clone()).collect();
        let mut abstract_by_id: HashMap<String, String> = HashMap::new();
        for chunk in cand_ids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let abs_sql = format!(
                r#"SELECT "ID", "ABSTRACT" FROM "{P_EXT}_TECHEDSESSIONS" WHERE "ID" IN ({ph})"#
            );
            let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(&conn, &abs_sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let id = next_opt_string(&mut iter).await?;
                let abs = next_opt_string(&mut iter).await?;
                if let (Some(id), Some(abs)) = (id, abs) {
                    abstract_by_id.insert(id, abs);
                }
            }
        }

        let selected: Vec<SessMeta> = if q.is_empty() {
            candidates
        } else {
            candidates
                .into_iter()
                .filter(|c| {
                    c.title.to_lowercase().contains(&q)
                        || abstract_by_id
                            .get(&c.id)
                            .is_some_and(|a| a.to_lowercase().contains(&q))
                })
                .take(limit)
                .collect()
        };
        if selected.is_empty() {
            return Ok(Vec::new());
        }

        let sel_ids: Vec<String> = selected.iter().map(|s| s.id.clone()).collect();
        let mut speakers_by_sess: HashMap<String, Vec<String>> = HashMap::new();
        for chunk in sel_ids.chunks(SQL_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let sp_sql = format!(
                r#"SELECT l."SESSION_ID", s."NAME" FROM "{P_EXT}_TECHEDSESSIONSPEAKERS" l JOIN "{P_EXT}_TECHEDSPEAKERS" s ON s."ID" = l."SPEAKER_ID" WHERE l."SESSION_ID" IN ({ph})"#
            );
            let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(&conn, &sp_sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let sid = next_opt_string(&mut iter).await?;
                let name = next_opt_string(&mut iter).await?;
                if let (Some(sid), Some(name)) = (sid, name) {
                    speakers_by_sess.entry(sid).or_default().push(name);
                }
            }
        }
        for names in speakers_by_sess.values_mut() {
            names.sort();
        }

        Ok(selected
            .into_iter()
            .map(|s| {
                let track = s
                    .track_id
                    .as_deref()
                    .and_then(|tid| track_slug_by_id.get(tid).cloned());
                let abstract_text = abstract_by_id.remove(&s.id);
                let speakers = speakers_by_sess.remove(&s.id).unwrap_or_default();
                TechEdSessionHit {
                    slug: s.slug,
                    title: s.title,
                    abstract_text,
                    venue: s.venue,
                    track,
                    scheduled_start: s.scheduled_start,
                    room: s.room,
                    url: s.url,
                    speakers,
                }
            })
            .collect())
    }

    async fn search_channels(
        &self,
        query: Option<&str>,
        category: Option<&str>,
        platform: Option<&str>,
        owner_scope: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ChannelHit>, McpDbError> {
        let q = query.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let conn = self.pool.get().await?;
        let mut clauses = vec![r#""ISPUBLISHED" = TRUE"#.to_owned()];
        let mut params: Vec<HdbValue<'_>> = Vec::new();

        if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push(r#""CATEGORY" = ?"#.to_owned());
            params.push(HdbValue::STRING(cat.to_owned()));
        }
        if let Some(plat) = platform.map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push(r#""PLATFORM" = ?"#.to_owned());
            params.push(HdbValue::STRING(plat.to_owned()));
        }
        match owner_scope
            .map(|s| s.trim().to_lowercase())
            .as_deref()
            .unwrap_or("all")
        {
            "sap" => clauses.push(r#""ISSAPOWNED" = TRUE"#.to_owned()),
            "community" => {
                clauses.push(r#"("ISSAPOWNED" = FALSE OR "ISSAPOWNED" IS NULL)"#.to_owned());
            }
            _ => {}
        }

        let sql = format!(
            r#"SELECT "NAME", "URL", "PURPOSE", "CATEGORY", "SUBCATEGORY", "PLATFORM", "ISSAPOWNED", "OWNERTYPE", "OWNERNAME", "STATUS", TO_NVARCHAR(SUBSTRING("FOCUSAREAS", 1, 4000)), TO_NVARCHAR(SUBSTRING("TAGS", 1, 4000)), "SLUG", "LINKSTATUS", "LINKSTATUSOVERRIDE" FROM "{P}_CHANNELS" WHERE {} ORDER BY "CATEGORY" ASC, "NAME" ASC"#,
            clauses.join(" AND ")
        );
        let mut rs = exec_query_params(&conn, &sql, params).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let name = next_opt_string(&mut iter).await?.unwrap_or_default();
            let url = next_opt_string(&mut iter).await?.unwrap_or_default();
            let purpose = next_opt_string(&mut iter).await?.unwrap_or_default();
            let category = next_opt_string(&mut iter).await?.unwrap_or_default();
            let subcategory = next_opt_string(&mut iter).await?.unwrap_or_default();
            let platform = next_opt_string(&mut iter).await?.unwrap_or_default();
            let is_sap_owned = next_opt_bool(&mut iter).await?.unwrap_or(false);
            let owner_type = next_opt_string(&mut iter).await?.unwrap_or_default();
            let owner_name = next_opt_string(&mut iter).await?.unwrap_or_default();
            let status = next_opt_string(&mut iter).await?.unwrap_or_default();
            let focus_raw = next_opt_string(&mut iter).await?;
            let tags_raw = next_opt_string(&mut iter).await?;
            let slug = next_opt_string(&mut iter).await?.unwrap_or_default();
            let link_status = next_opt_string(&mut iter).await?;
            let link_override = next_opt_string(&mut iter).await?;

            let effective = link_override
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(link_status.as_deref());
            if effective == Some("BROKEN") {
                continue;
            }
            let focus_areas = parse_json_string_array(focus_raw.as_deref());
            let tags = parse_json_string_array(tags_raw.as_deref());
            if !q.is_empty()
                && !name.to_lowercase().contains(&q)
                && !purpose.to_lowercase().contains(&q)
                && !tags.iter().any(|t| t.to_lowercase().contains(&q))
            {
                continue;
            }
            out.push(ChannelHit {
                name,
                url,
                purpose,
                category,
                subcategory,
                platform,
                is_sap_owned,
                owner_type,
                owner_name,
                status,
                focus_areas,
                tags,
                slug,
            });
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    async fn lookup_sap_term(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SapTermHit>, McpDbError> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let q_lower = q.to_lowercase();
        let like = format!("%{q_lower}%");
        let cap = limit.clamp(1, 50);
        let conn = self.pool.get().await?;

        let cols = r#""ID", "REQUESTID", "SLUG", "CANONICALNAME", "NAMETYPE", "PRODUCTCATEGORY", "APPROVEDABBREVIATION", "DESCRIPTORS", "TRADEMARK", "DEFINITION", TO_NVARCHAR(SUBSTRING("FORMERLYKNOWNAS", 1, 4000)), "SHORTTOOLTIP", "PUBLICDOCSURL""#;

        let mut by_id: HashMap<String, SapTermHit> = HashMap::new();
        let record = |map: &mut HashMap<String, SapTermHit>, id: String, hit: SapTermHit| {
            let replace = map.get(&id).is_none_or(|e| hit.score > e.score);
            if replace {
                map.insert(id, hit);
            }
        };

        // 1. Exact canonical / abbreviation / requestId / slug
        let exact_sql = format!(
            r#"SELECT TOP {cap} {cols} FROM "{P}_NAMINGENTRIES" WHERE LOWER("CANONICALNAME") = ? OR LOWER("APPROVEDABBREVIATION") = ? OR "REQUESTID" = ? OR LOWER("SLUG") = ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &exact_sql,
            vec![
                HdbValue::STRING(q_lower.clone()),
                HdbValue::STRING(q_lower.clone()),
                HdbValue::STRING(q.to_owned()),
                HdbValue::STRING(q_lower.clone()),
            ],
        )
        .await?;
        while let Some(row) = rs.next_row().await? {
            if let Some((id, hit)) =
                decode_sap_term_row(row, "EXACT_CANONICAL".to_owned(), 100).await?
            {
                record(&mut by_id, id, hit);
            }
        }
        drop(rs);

        // 2. NamingTermMappings
        let map_cap = cap * 2;
        let map_sql = format!(
            r#"SELECT TOP {map_cap} "ENTRY_ID", "TERM", "KIND" FROM "{P}_NAMINGTERMMAPPINGS" WHERE "TERMLOWER" = ? OR "TERMLOWER" LIKE ?"#
        );
        let mut rs = exec_query_params(
            &conn,
            &map_sql,
            vec![
                HdbValue::STRING(q_lower.clone()),
                HdbValue::STRING(like.clone()),
            ],
        )
        .await?;
        let mut mapping_hits: Vec<(String, String, String)> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let eid = next_opt_string(&mut iter).await?;
            let term = next_opt_string(&mut iter).await?;
            let kind = next_opt_string(&mut iter).await?;
            if let (Some(eid), Some(term), Some(kind)) = (eid, term, kind) {
                mapping_hits.push((eid, term, kind));
            }
        }
        drop(rs);

        if !mapping_hits.is_empty() {
            let eids: Vec<String> = mapping_hits
                .iter()
                .map(|(eid, _, _)| eid.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let mut entry_map: HashMap<String, SapTermHit> = HashMap::new();
            for chunk in eids.chunks(SQL_CHUNK_SIZE) {
                let ph = placeholders(chunk.len());
                let sql = format!(r#"SELECT {cols} FROM "{P}_NAMINGENTRIES" WHERE "ID" IN ({ph})"#);
                let params = chunk.iter().cloned().map(HdbValue::STRING).collect();
                let mut rs = exec_query_params(&conn, &sql, params).await?;
                while let Some(row) = rs.next_row().await? {
                    if let Some((id, hit)) = decode_sap_term_row(row, String::new(), 0).await? {
                        entry_map.insert(id, hit);
                    }
                }
            }
            for (eid, term, kind) in mapping_hits {
                if let Some(base) = entry_map.get(&eid) {
                    let mut hit = base.clone();
                    hit.match_reason = format!("MAPPED_{kind}:{term}");
                    hit.score = if term.eq_ignore_ascii_case(&q_lower) {
                        95
                    } else {
                        80
                    };
                    record(&mut by_id, eid, hit);
                }
            }
        }

        // 3. Substring match on canonicalName / definition
        if by_id.len() < cap {
            let sub_sql = format!(
                r#"SELECT TOP {map_cap} {cols} FROM "{P}_NAMINGENTRIES" WHERE LOWER("CANONICALNAME") LIKE ? OR LOWER("DEFINITION") LIKE ?"#
            );
            let mut rs = exec_query_params(
                &conn,
                &sub_sql,
                vec![HdbValue::STRING(like.clone()), HdbValue::STRING(like)],
            )
            .await?;
            while let Some(row) = rs.next_row().await? {
                if let Some((id, mut hit)) = decode_sap_term_row(row, String::new(), 0).await? {
                    let cn_lower = hit.canonical_name.as_deref().unwrap_or("").to_lowercase();
                    let (reason, score) = if cn_lower.starts_with(&q_lower) {
                        ("NAME_SUBSTRING", 85)
                    } else if cn_lower.contains(&q_lower) {
                        ("NAME_SUBSTRING", 75)
                    } else {
                        ("DEFINITION_MATCH", 50)
                    };
                    hit.match_reason = reason.to_owned();
                    hit.score = score;
                    record(&mut by_id, id, hit);
                }
            }
        }

        let mut hits: Vec<SapTermHit> = by_id.into_values().collect();
        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.canonical_name.cmp(&b.canonical_name))
        });
        hits.truncate(cap);
        Ok(hits)
    }

    async fn kg_shared_concepts(
        &self,
        slug_a: &str,
        slug_b: &str,
    ) -> Result<Vec<SharedConceptItem>, McpDbError> {
        let a = slug_a.trim().to_lowercase();
        let b = slug_b.trim().to_lowercase();
        if a.is_empty() || b.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"SELECT DISTINCT c."SLUG", c."NAME" FROM "{P}_TUTORIALCONCEPTLINKS" la JOIN "{P}_TUTORIALS" ta ON ta."ID" = la."TUTORIAL_ID" JOIN "{P}_TUTORIALCONCEPTLINKS" lb ON lb."CONCEPT_ID" = la."CONCEPT_ID" AND lb."PREDICATE" = 'teaches' JOIN "{P}_TUTORIALS" tb ON tb."ID" = lb."TUTORIAL_ID" JOIN "{P}_CONCEPTS" c ON c."ID" = la."CONCEPT_ID" WHERE la."PREDICATE" = 'teaches' AND c."STATUS" = 'ACTIVE' AND LOWER(ta."SLUG") = ? AND LOWER(tb."SLUG") = ? ORDER BY c."SLUG" ASC"#
        );
        let mut rs =
            exec_query_params(&conn, &sql, vec![HdbValue::STRING(a), HdbValue::STRING(b)]).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let slug = next_opt_string(&mut iter).await?.unwrap_or_default();
            let name = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| slug.clone());
            out.push(SharedConceptItem {
                concept_slug: slug,
                name,
            });
        }
        Ok(out)
    }

    async fn kg_neighborhood(
        &self,
        slug: &str,
        depth: usize,
        has_prerelease: bool,
    ) -> Result<KgNeighborhoodResult, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() || depth == 0 {
            return Ok(KgNeighborhoodResult::default());
        }
        let conn = self.pool.get().await?;
        let vis_t = visibility_clause(has_prerelease, "t.");

        // 1. Teaches arm
        let teaches_sql = format!(
            r#"SELECT TOP {depth} c."SLUG", c."NAME", COALESCE(l."CONFIDENCE", 1.0) FROM "{P}_TUTORIALS" t JOIN "{P}_TUTORIALCONCEPTLINKS" l ON l."TUTORIAL_ID" = t."ID" AND l."PREDICATE" = 'teaches' JOIN "{P}_CONCEPTS" c ON c."ID" = l."CONCEPT_ID" AND c."STATUS" = 'ACTIVE' WHERE LOWER(t."SLUG") = ? AND {vis_t} ORDER BY COALESCE(l."CONFIDENCE", 1.0) DESC, c."SLUG" ASC"#
        );
        let mut rs =
            exec_query_params(&conn, &teaches_sql, vec![HdbValue::STRING(lc.clone())]).await?;
        let mut teaches = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let c_slug = next_opt_string(&mut iter).await?.unwrap_or_default();
            let c_name = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| c_slug.clone());
            let score = next_opt_f64(&mut iter).await?.unwrap_or(1.0);
            teaches.push(KgArmEntry {
                slug: c_slug,
                title: c_name,
                score,
                isolated: false,
            });
        }
        drop(rs);

        let vis_o = visibility_clause(has_prerelease, "o.");

        // 2. Prerequisites arm: anchor teaches source, source -requires-> target, other tutorial teaches target
        let prereq_sql = format!(
            r#"SELECT TOP {depth} o."SLUG", o."TITLE", SUM(COALESCE(e."CONFIDENCE", 1.0)) AS "SCORE" FROM "{P}_TUTORIALS" t JOIN "{P}_TUTORIALCONCEPTLINKS" lt ON lt."TUTORIAL_ID" = t."ID" AND lt."PREDICATE" = 'teaches' JOIN "{P}_CONCEPTEDGES" e ON e."SOURCE_ID" = lt."CONCEPT_ID" AND e."PREDICATE" = 'requires' AND e."STATUS" = 'ACTIVE' JOIN "{P}_TUTORIALCONCEPTLINKS" lo ON lo."CONCEPT_ID" = e."TARGET_ID" AND lo."PREDICATE" = 'teaches' JOIN "{P}_TUTORIALS" o ON o."ID" = lo."TUTORIAL_ID" WHERE LOWER(t."SLUG") = ? AND o."ID" != t."ID" AND {vis_t} AND {vis_o} GROUP BY o."SLUG", o."TITLE" ORDER BY "SCORE" DESC, o."SLUG" ASC"#
        );
        let prerequisites = query_arm_entries(&conn, &prereq_sql, &lc).await?;

        // 3. What-to-learn-next arm: reverse requires + co-completions
        let next_sql = format!(
            r#"SELECT TOP {depth} o."SLUG", o."TITLE", SUM(COALESCE(e."CONFIDENCE", 1.0)) AS "SCORE" FROM "{P}_TUTORIALS" t JOIN "{P}_TUTORIALCONCEPTLINKS" lt ON lt."TUTORIAL_ID" = t."ID" AND lt."PREDICATE" = 'teaches' JOIN "{P}_CONCEPTEDGES" e ON e."TARGET_ID" = lt."CONCEPT_ID" AND e."PREDICATE" = 'requires' AND e."STATUS" = 'ACTIVE' JOIN "{P}_TUTORIALCONCEPTLINKS" lo ON lo."CONCEPT_ID" = e."SOURCE_ID" AND lo."PREDICATE" = 'teaches' JOIN "{P}_TUTORIALS" o ON o."ID" = lo."TUTORIAL_ID" WHERE LOWER(t."SLUG") = ? AND o."ID" != t."ID" AND {vis_t} AND {vis_o} GROUP BY o."SLUG", o."TITLE" ORDER BY "SCORE" DESC, o."SLUG" ASC"#
        );
        let mut next_map: HashMap<String, KgArmEntry> = query_arm_entries(&conn, &next_sql, &lc)
            .await?
            .into_iter()
            .map(|e| (e.slug.clone(), e))
            .collect();

        // Merge co-completions into what_to_learn_next (fail-open)
        let co_sql = format!(
            r#"SELECT TOP {depth} o."SLUG", o."TITLE", c."SCORE" FROM "{P}_COCOMPLETIONS" c JOIN "{P}_TUTORIALS" o ON LOWER(o."SLUG") = LOWER(c."TARGETSLUG") WHERE LOWER(c."SOURCESLUG") = ? AND LOWER(o."SLUG") != ? AND {vis_o} ORDER BY c."SCORE" DESC"#
        );
        if let Ok(mut rs) = exec_query_params(
            &conn,
            &co_sql,
            vec![HdbValue::STRING(lc.clone()), HdbValue::STRING(lc.clone())],
        )
        .await
        {
            while let Ok(Some(row)) = rs.next_row().await {
                let mut iter = row.into_iter();
                let s = next_opt_string(&mut iter)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default()
                    .to_lowercase();
                let title = next_opt_string(&mut iter)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| s.clone());
                let score = next_opt_f64(&mut iter).await.ok().flatten().unwrap_or(0.0);
                if !s.is_empty() {
                    next_map
                        .entry(s.clone())
                        .and_modify(|e| e.score += score)
                        .or_insert(KgArmEntry {
                            slug: s,
                            title,
                            score,
                            isolated: false,
                        });
                }
            }
        }
        let mut what_to_learn_next: Vec<KgArmEntry> = next_map.into_values().collect();
        what_to_learn_next.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.slug.cmp(&b.slug))
        });
        what_to_learn_next.truncate(depth);

        // 4. Shared-concepts arm
        let shared_sql = format!(
            r#"SELECT TOP {depth} o."SLUG", o."TITLE", COUNT(DISTINCT lt."CONCEPT_ID") AS "SCORE" FROM "{P}_TUTORIALS" t JOIN "{P}_TUTORIALCONCEPTLINKS" lt ON lt."TUTORIAL_ID" = t."ID" AND lt."PREDICATE" = 'teaches' JOIN "{P}_TUTORIALCONCEPTLINKS" lo ON lo."CONCEPT_ID" = lt."CONCEPT_ID" AND lo."PREDICATE" = 'teaches' JOIN "{P}_TUTORIALS" o ON o."ID" = lo."TUTORIAL_ID" WHERE LOWER(t."SLUG") = ? AND o."ID" != t."ID" AND {vis_t} AND {vis_o} GROUP BY o."SLUG", o."TITLE" ORDER BY "SCORE" DESC, o."SLUG" ASC"#
        );
        let shared_concepts = query_arm_entries(&conn, &shared_sql, &lc).await?;

        Ok(KgNeighborhoodResult {
            prerequisites,
            what_to_learn_next,
            shared_concepts,
            teaches,
        })
    }

    async fn kg_search_concepts(
        &self,
        query: &str,
        max_concepts: usize,
        max_tutorials: usize,
        has_prerelease: bool,
    ) -> Result<KgSearchConceptsResult, McpDbError> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Ok(KgSearchConceptsResult::default());
        }
        let like = format!("%{q}%");
        let conn = self.pool.get().await?;
        let cap_c = max_concepts.clamp(1, 25);
        let cap_t = max_tutorials.clamp(1, 25);

        let c_sql = format!(
            r#"SELECT TOP {cap_c} "ID", "SLUG", "NAME", "DESCRIPTION", "ALIASSEARCHBLOB" FROM "{P}_CONCEPTS" WHERE "STATUS" = 'ACTIVE' AND (LOWER("SLUG") LIKE ? OR LOWER("NAME") LIKE ? OR LOWER("ALIASSEARCHBLOB") LIKE ? OR LOWER("DESCRIPTION") LIKE ?)"#
        );
        let mut rs = exec_query_params(
            &conn,
            &c_sql,
            vec![
                HdbValue::STRING(like.clone()),
                HdbValue::STRING(like.clone()),
                HdbValue::STRING(like.clone()),
                HdbValue::STRING(like),
            ],
        )
        .await?;

        let mut concept_rows: Vec<(String, KgConceptSearchHit)> = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let Some(id) = next_opt_string(&mut iter).await? else {
                continue;
            };
            let slug = next_opt_string(&mut iter).await?.unwrap_or_default();
            let name = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| slug.clone());
            let _desc = next_opt_string(&mut iter).await?;
            let _alias = next_opt_string(&mut iter).await?;
            let sl = slug.to_lowercase();
            let nl = name.to_lowercase();
            let score = if sl == q || nl == q {
                1.0
            } else if sl.starts_with(&q) || nl.starts_with(&q) {
                0.85
            } else if sl.contains(&q) || nl.contains(&q) {
                0.70
            } else {
                0.50
            };
            concept_rows.push((id, KgConceptSearchHit { slug, name, score }));
        }
        drop(rs);
        concept_rows.sort_by(|a, b| {
            b.1.score
                .total_cmp(&a.1.score)
                .then_with(|| a.1.slug.cmp(&b.1.slug))
        });

        let mut tutorials = Vec::new();
        if !concept_rows.is_empty() {
            let cids: Vec<String> = concept_rows.iter().map(|(id, _)| id.clone()).collect();
            let ph = placeholders(cids.len());
            let vis = visibility_clause(has_prerelease, "t.");
            let t_sql = format!(
                r#"SELECT TOP {cap_t} t."SLUG", t."TITLE", SUM(COALESCE(l."CONFIDENCE", 1.0)) AS "SCORE" FROM "{P}_TUTORIALCONCEPTLINKS" l JOIN "{P}_TUTORIALS" t ON t."ID" = l."TUTORIAL_ID" WHERE l."PREDICATE" = 'teaches' AND l."CONCEPT_ID" IN ({ph}) AND {vis} GROUP BY t."SLUG", t."TITLE" ORDER BY "SCORE" DESC, t."SLUG" ASC"#
            );
            let params = cids.into_iter().map(HdbValue::STRING).collect();
            let mut rs = exec_query_params(&conn, &t_sql, params).await?;
            while let Some(row) = rs.next_row().await? {
                let mut iter = row.into_iter();
                let slug = next_opt_string(&mut iter)
                    .await?
                    .unwrap_or_default()
                    .to_lowercase();
                let title = next_opt_string(&mut iter)
                    .await?
                    .unwrap_or_else(|| slug.clone());
                let score = next_opt_f64(&mut iter).await?.unwrap_or(0.0);
                tutorials.push(KgTutorialSearchHit { slug, title, score });
            }
        }

        Ok(KgSearchConceptsResult {
            concepts: concept_rows.into_iter().map(|(_, h)| h).collect(),
            tutorials,
        })
    }

    async fn kg_community(
        &self,
        community_fingerprint: &str,
    ) -> Result<KgCommunityResult, McpDbError> {
        let fp = community_fingerprint.trim();
        if fp.is_empty() {
            return Ok(KgCommunityResult::default());
        }
        let conn = self.pool.get().await?;

        let mem_sql = format!(
            r#"SELECT "SLUG" FROM "{P}_KGCOMMUNITY" WHERE "COMMUNITYFINGERPRINT" = ? AND "VERTEXTYPE" = 'tutorial' ORDER BY "SLUG" ASC"#
        );
        let mut rs =
            exec_query_params(&conn, &mem_sql, vec![HdbValue::STRING(fp.to_owned())]).await?;
        let mut members = Vec::new();
        while let Some(row) = rs.next_row().await? {
            if let Some(slug) = next_opt_string(&mut row.into_iter()).await? {
                members.push(KgCommunityMember {
                    title: slug.clone(),
                    slug,
                });
            }
        }
        drop(rs);

        let lbl_sql = format!(
            r#"SELECT TOP 1 "LABEL" FROM "{P}_KGCOMMUNITYLABEL" WHERE "COMMUNITYFINGERPRINT" = ?"#
        );
        let mut rs =
            exec_query_params(&conn, &lbl_sql, vec![HdbValue::STRING(fp.to_owned())]).await?;
        let label = match rs.next_row().await? {
            Some(row) => next_opt_string(&mut row.into_iter()).await?,
            None => None,
        };
        drop(rs);

        let mis_sql = format!(
            r#"SELECT TOP 1 "SLUG" FROM "{P}_MISSIONS" WHERE "SOURCEKGCOMMUNITYFINGERPRINT" = ?"#
        );
        let mut rs =
            exec_query_params(&conn, &mis_sql, vec![HdbValue::STRING(fp.to_owned())]).await?;
        let promoted_to_mission_slug = match rs.next_row().await? {
            Some(row) => next_opt_string(&mut row.into_iter()).await?,
            None => None,
        };

        Ok(KgCommunityResult {
            community_id: fp.to_owned(),
            label,
            size: members.len() as i32,
            member_tutorials: members,
            promoted_to_mission_slug,
        })
    }

    async fn kg_learning_path(
        &self,
        goal: &str,
        goal_type: &str,
        user_id: Option<&str>,
        has_prerelease: bool,
    ) -> Result<KgLearningPathResult, McpDbError> {
        let gt = goal_type.trim();
        let g = goal.trim().to_lowercase();
        if !matches!(gt, "tutorial" | "mission" | "group" | "next-best") {
            return Err(McpDbError::BadRequest(format!("Invalid goalType: {gt}")));
        }
        if gt != "next-best" && g.is_empty() {
            return Err(McpDbError::BadRequest("goal is required".into()));
        }

        let conn = self.pool.get().await?;
        let vis_t = visibility_clause(has_prerelease, "t.");

        // 1. Load active requires edges
        let edge_sql = format!(
            r#"SELECT cs."SLUG", ct."SLUG", COALESCE(e."CONFIDENCE", 0.5) FROM "{P}_CONCEPTEDGES" e JOIN "{P}_CONCEPTS" cs ON cs."ID" = e."SOURCE_ID" AND cs."STATUS" = 'ACTIVE' JOIN "{P}_CONCEPTS" ct ON ct."ID" = e."TARGET_ID" AND ct."STATUS" = 'ACTIVE' WHERE e."PREDICATE" = 'requires' AND e."STATUS" = 'ACTIVE'"#
        );
        let mut rs = conn.connection().query(&edge_sql).await?;
        let mut requires = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let src = next_opt_string(&mut iter).await?;
            let tgt = next_opt_string(&mut iter).await?;
            let conf = next_opt_f64(&mut iter).await?.unwrap_or(0.5);
            if let (Some(source), Some(target)) = (src, tgt) {
                requires.push(RequiresEdge {
                    source,
                    target,
                    confidence: conf,
                });
            }
        }
        drop(rs);

        // 2. Load teaches links for visible tutorials
        let teach_sql = format!(
            r#"SELECT c."SLUG", LOWER(t."SLUG"), t."ID", t."LEGACYID" FROM "{P}_TUTORIALCONCEPTLINKS" l JOIN "{P}_CONCEPTS" c ON c."ID" = l."CONCEPT_ID" AND c."STATUS" = 'ACTIVE' JOIN "{P}_TUTORIALS" t ON t."ID" = l."TUTORIAL_ID" WHERE l."PREDICATE" = 'teaches' AND {vis_t}"#
        );
        let mut rs = conn.connection().query(&teach_sql).await?;
        let mut teaches: HashMap<String, Vec<String>> = HashMap::new();
        let mut concepts_by_tut_slug: HashMap<String, Vec<String>> = HashMap::new();
        let mut concepts_by_tut_id: HashMap<String, Vec<String>> = HashMap::new();
        let mut concepts_by_tut_lid: HashMap<i32, Vec<String>> = HashMap::new();

        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let c_slug = next_opt_string(&mut iter).await?;
            let t_slug = next_opt_string(&mut iter).await?;
            let t_id = next_opt_string(&mut iter).await?;
            let t_lid = next_opt_i32(&mut iter).await?;
            if let (Some(cs), Some(ts)) = (c_slug, t_slug) {
                teaches.entry(cs.clone()).or_default().push(ts.clone());
                concepts_by_tut_slug.entry(ts).or_default().push(cs.clone());
                if let Some(tid) = t_id {
                    concepts_by_tut_id.entry(tid).or_default().push(cs.clone());
                }
                if let Some(lid) = t_lid {
                    concepts_by_tut_lid.entry(lid).or_default().push(cs);
                }
            }
        }
        drop(rs);

        // 3. Optional TutorialRank scores (fail-open)
        let mut tutorial_rank: HashMap<String, f64> = HashMap::new();
        let rank_sql = format!(r#"SELECT LOWER("SLUG"), "SCORE" FROM "{P}_TUTORIALRANK""#);
        if let Ok(mut rs) = conn.connection().query(&rank_sql).await {
            while let Ok(Some(row)) = rs.next_row().await {
                let mut iter = row.into_iter();
                let s = next_opt_string(&mut iter).await.ok().flatten();
                let sc = next_opt_f64(&mut iter).await.ok().flatten();
                if let (Some(s), Some(sc)) = (s, sc) {
                    tutorial_rank.insert(s, sc);
                }
            }
        }

        // 4. Resolve goal concepts
        let mut goal_concepts: Vec<String> = Vec::new();
        match gt {
            "tutorial" => {
                if let Some(cs) = concepts_by_tut_slug.get(&g) {
                    goal_concepts.extend(cs.iter().cloned());
                }
            }
            "mission" => {
                let m_sql = format!(
                    r#"SELECT i."TUTORIAL_ID" FROM "{P}_MISSIONS" m JOIN "{P}_COMPLETIONPATHS" p ON p."MISSION_ID" = m."ID" JOIN "{P}_COMPLETIONPATHITEMS" i ON i."PATH_ID" = p."ID" WHERE LOWER(m."SLUG") = ? AND m."PUBLISHED" = TRUE AND i."TASKTYPE" = 'TUTORIAL' AND i."TUTORIAL_ID" IS NOT NULL"#
                );
                let mut rs =
                    exec_query_params(&conn, &m_sql, vec![HdbValue::STRING(g.clone())]).await?;
                while let Some(row) = rs.next_row().await? {
                    if let Some(tid) = next_opt_string(&mut row.into_iter()).await?
                        && let Some(cs) = concepts_by_tut_id.get(&tid)
                    {
                        goal_concepts.extend(cs.iter().cloned());
                    }
                }
            }
            "group" => {
                let g_sql = format!(
                    r#"SELECT i."TUTORIAL_ID" FROM "{P}_GROUPS" grp JOIN "{P}_GROUPPATHITEMS" i ON i."GROUP_ID" = grp."ID" WHERE LOWER(grp."SLUG") = ?"#
                );
                let mut rs =
                    exec_query_params(&conn, &g_sql, vec![HdbValue::STRING(g.clone())]).await?;
                while let Some(row) = rs.next_row().await? {
                    if let Some(tid) = next_opt_string(&mut row.into_iter()).await?
                        && let Some(cs) = concepts_by_tut_id.get(&tid)
                    {
                        goal_concepts.extend(cs.iter().cloned());
                    }
                }
            }
            _ => {}
        }

        // 5. Personalization from TaskRecords (if user_id provided)
        let mut learned_concepts = Vec::new();
        let mut partial_concepts = Vec::new();
        if let Some(uid) = user_id {
            let rec_sql = format!(
                r#"SELECT "TASKLEGACYID", "STATUS" FROM "{P}_TASKRECORDS" WHERE "USER_ID" = ? AND "TASKTYPE" = 'TUTORIAL'"#
            );
            if let Ok(mut rs) =
                exec_query_params(&conn, &rec_sql, vec![HdbValue::STRING(uid.to_owned())]).await
            {
                while let Ok(Some(row)) = rs.next_row().await {
                    let mut iter = row.into_iter();
                    let lid = next_opt_i32(&mut iter).await.ok().flatten();
                    let st = next_opt_string(&mut iter).await.ok().flatten();
                    if let (Some(lid), Some(st)) = (lid, st)
                        && let Some(cs) = concepts_by_tut_lid.get(&lid)
                    {
                        if st == "COMPLETED" || st == "SUPERSEDED" {
                            learned_concepts.extend(cs.iter().cloned());
                        } else if st == "IN_PROGRESS" {
                            partial_concepts.extend(cs.iter().cloned());
                        }
                    }
                }
            }
        }

        let graph = LearningPathGraph {
            goal_concepts,
            requires,
            teaches,
            tutorial_rank,
            completed_tutorials: HashSet::new(),
        };
        Ok(compute_learning_path(
            gt,
            &g,
            &learned_concepts,
            &partial_concepts,
            &graph,
            None,
        ))
    }

    async fn get_my_recommended_tutorials(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError> {
        self.load_recommended_for_kind(user_id, "tutorial", limit)
            .await
    }

    async fn get_my_recommended_missions(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError> {
        self.load_recommended_for_kind(user_id, "mission", limit)
            .await
    }

    async fn get_recent_videos(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::models::RecentVideoItem>, McpDbError> {
        let cap = limit.clamp(1, 50);
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"SELECT TOP {cap} "YOUTUBEVIDEOID", "TITLE", "THUMBNAILURL", "PUBLISHEDAT" FROM "{P_EXT}_VIDEOS" ORDER BY "PUBLISHEDAT" DESC"#
        );
        let mut rs = match exec_query_params(&conn, &sql, vec![]).await {
            Ok(rs) => rs,
            Err(err) => {
                tracing::warn!(error = %err, "get_recent_videos DB query failed (fail-open)");
                return Ok(Vec::new());
            }
        };
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            out.push(crate::models::RecentVideoItem {
                video_id: next_opt_string(&mut iter).await?.unwrap_or_default(),
                title: next_opt_string(&mut iter).await?.unwrap_or_default(),
                thumbnail: next_opt_string(&mut iter).await?.unwrap_or_default(),
                published_at: next_opt_string(&mut iter).await?,
            });
        }
        Ok(out)
    }

    async fn list_resource_slugs(
        &self,
        kind: &str,
        has_prerelease: bool,
        limit: usize,
    ) -> Result<Vec<ResourceListEntry>, McpDbError> {
        let cap = limit.min(RESOURCE_LIST_CAP);
        let conn = self.pool.get().await?;
        let sql = match kind {
            "tutorial" => {
                let vis = visibility_clause(has_prerelease, "");
                format!(
                    r#"SELECT TOP {cap} "ID", "SLUG", "TITLE" FROM "{P}_TUTORIALS" WHERE {vis} ORDER BY "SLUG" ASC"#
                )
            }
            "mission" => format!(
                r#"SELECT TOP {cap} "ID", "SLUG", "TITLE" FROM "{P}_MISSIONS" WHERE "PUBLISHED" = TRUE AND "STATUS" = 'ACTIVE' ORDER BY "SLUG" ASC"#
            ),
            "concept" => format!(
                r#"SELECT TOP {cap} "ID", "SLUG", "NAME" FROM "{P}_CONCEPTS" WHERE "STATUS" = 'ACTIVE' ORDER BY "SLUG" ASC"#
            ),
            _ => {
                return Err(McpDbError::BadRequest(format!(
                    "unknown resource kind: {kind}"
                )));
            }
        };

        let mut rs = conn.connection().query(&sql).await?;
        let mut out = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter).await?.unwrap_or_default();
            let slug = next_opt_string(&mut iter)
                .await?
                .unwrap_or_default()
                .to_lowercase();
            let name = next_opt_string(&mut iter)
                .await?
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if slug.is_empty() {
                        id.clone()
                    } else {
                        slug.clone()
                    }
                });
            let uri_key = if kind == "concept" && !id.is_empty() {
                &id
            } else {
                &slug
            };
            out.push(ResourceListEntry {
                uri: format!("{kind}://{uri_key}"),
                slug,
                name,
            });
        }
        Ok(out)
    }

    async fn read_tutorial_resource(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<TutorialResource, McpDbError> {
        let s = slug.trim().to_lowercase();
        let conn = self.pool.get().await?;
        let vis = visibility_clause(has_prerelease, "");
        let tut_sql = format!(
            r#"SELECT TOP 1 "ID", "TITLE" FROM "{P}_TUTORIALS" WHERE LOWER("SLUG") = ? AND {vis}"#
        );
        let mut rs = exec_query_params(&conn, &tut_sql, vec![HdbValue::STRING(s.clone())]).await?;
        let Some(row) = rs.next_row().await? else {
            return Ok(TutorialResource {
                slug: s.clone(),
                title: s,
                total_steps: 0,
                steps: Vec::new(),
                tags: Vec::new(),
            });
        };
        let mut iter = row.into_iter();
        let Some(tid) = next_opt_string(&mut iter).await? else {
            return Ok(TutorialResource {
                slug: s.clone(),
                title: s,
                total_steps: 0,
                steps: Vec::new(),
                tags: Vec::new(),
            });
        };
        let title = next_opt_string(&mut iter)
            .await?
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| s.clone());
        drop(rs);

        let steps_sql = format!(
            r#"SELECT "STEPORDER", "TITLE" FROM "{P}_STEPS" WHERE "TUTORIAL_ID" = ? AND ("STATUS" IS NULL OR "STATUS" != 'INACTIVE') ORDER BY "STEPORDER" ASC"#
        );
        let mut rs = exec_query_params(&conn, &steps_sql, vec![HdbValue::STRING(tid)]).await?;
        let mut steps = Vec::new();
        while let Some(row) = rs.next_row().await? {
            let mut iter = row.into_iter();
            let n = next_opt_i32(&mut iter).await?.unwrap_or(0);
            let st_title = next_opt_string(&mut iter).await?.unwrap_or_default();
            steps.push(ResourceStepEntry { n, title: st_title });
        }

        Ok(TutorialResource {
            slug: s,
            title,
            total_steps: steps.len() as i32,
            steps,
            tags: Vec::new(),
        })
    }

    async fn read_mission_resource(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<MissionDetail, McpDbError> {
        let s = slug.trim().to_lowercase();
        match self.get_mission(&s, has_prerelease).await? {
            Some(detail) => Ok(detail),
            None => Ok(MissionDetail {
                slug: s.clone(),
                title: s,
                description: String::new(),
                tutorials: Vec::new(),
            }),
        }
    }

    async fn read_concept_resource(&self, id_or_slug: &str) -> Result<ConceptResource, McpDbError> {
        let conn = self.pool.get().await?;
        let by_id_sql = format!(
            r#"SELECT TOP 1 "ID", "SLUG", "NAME" FROM "{P}_CONCEPTS" WHERE "ID" = ? AND "STATUS" = 'ACTIVE'"#
        );
        let mut rs = exec_query_params(
            &conn,
            &by_id_sql,
            vec![HdbValue::STRING(id_or_slug.to_owned())],
        )
        .await?;
        let found = match rs.next_row().await? {
            Some(row) => Some(row),
            None => {
                drop(rs);
                let by_slug_sql = format!(
                    r#"SELECT TOP 1 "ID", "SLUG", "NAME" FROM "{P}_CONCEPTS" WHERE LOWER("SLUG") = ? AND "STATUS" = 'ACTIVE'"#
                );
                let mut rs2 = exec_query_params(
                    &conn,
                    &by_slug_sql,
                    vec![HdbValue::STRING(id_or_slug.to_lowercase())],
                )
                .await?;
                rs2.next_row().await?
            }
        };

        if let Some(row) = found {
            let mut iter = row.into_iter();
            let id = next_opt_string(&mut iter)
                .await?
                .unwrap_or_else(|| id_or_slug.to_owned());
            let slug = next_opt_string(&mut iter).await?;
            let name = next_opt_string(&mut iter).await?;
            Ok(ConceptResource {
                id,
                slug,
                name,
                teaching_tutorials: Vec::new(),
                related_concepts: Vec::new(),
            })
        } else {
            Ok(ConceptResource {
                id: id_or_slug.to_owned(),
                slug: None,
                name: None,
                teaching_tutorials: Vec::new(),
                related_concepts: Vec::new(),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Low-level HANA query & row-decoding helpers
// ---------------------------------------------------------------------------

async fn query_arm_entries(
    conn: &PooledHana,
    sql: &str,
    lc_slug: &str,
) -> Result<Vec<KgArmEntry>, McpDbError> {
    let mut rs = exec_query_params(conn, sql, vec![HdbValue::STRING(lc_slug.to_owned())]).await?;
    let mut out = Vec::new();
    while let Some(row) = rs.next_row().await? {
        let mut iter = row.into_iter();
        let slug = next_opt_string(&mut iter)
            .await?
            .unwrap_or_default()
            .to_lowercase();
        let title = next_opt_string(&mut iter)
            .await?
            .unwrap_or_else(|| slug.clone());
        let score = next_opt_f64(&mut iter).await?.unwrap_or(0.0);
        out.push(KgArmEntry {
            slug,
            title,
            score,
            isolated: false,
        });
    }
    Ok(out)
}

async fn decode_sap_term_row(
    row: Row,
    match_reason: String,
    score: i32,
) -> Result<Option<(String, SapTermHit)>, McpDbError> {
    let mut iter = row.into_iter();
    let Some(id) = next_opt_string(&mut iter).await? else {
        return Ok(None);
    };
    let request_id = next_opt_string(&mut iter).await?;
    let slug = next_opt_string(&mut iter).await?;
    let canonical_name = next_opt_string(&mut iter).await?;
    let name_type = next_opt_string(&mut iter).await?;
    let product_category = next_opt_string(&mut iter).await?;
    let approved_abbreviation = next_opt_string(&mut iter).await?;
    let descriptors = next_opt_string(&mut iter).await?;
    let trademark = next_opt_string(&mut iter).await?;
    let definition = next_opt_string(&mut iter).await?;
    let fka_raw = next_opt_string(&mut iter).await?;
    let short_tooltip = next_opt_string(&mut iter).await?;
    let public_docs_url = next_opt_string(&mut iter).await?;
    Ok(Some((
        id,
        SapTermHit {
            request_id,
            slug,
            canonical_name,
            name_type,
            product_category,
            approved_abbreviation,
            descriptors,
            trademark,
            definition,
            formerly_known_as: parse_json_string_array(fka_raw.as_deref()),
            short_tooltip,
            public_docs_url,
            match_reason,
            score,
        },
    )))
}

fn placeholders(count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(count * 3);
    for i in 0..count {
        if i > 0 {
            out.push_str(", ");
        }
        out.push('?');
    }
    out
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
) -> Result<ResultSet, McpDbError> {
    let mut stmt = conn.connection().prepare(sql).await?;
    let resp = stmt.execute_row(params).await?;
    Ok(resp.into_result_set()?)
}

async fn exec_dml_params(
    conn: &PooledHana,
    sql: &str,
    params: Vec<HdbValue<'_>>,
) -> Result<usize, McpDbError> {
    let mut stmt = conn.connection().prepare(sql).await?;
    let resp = stmt.execute_row(params).await?;
    Ok(response_affected_rows(resp))
}

async fn next_opt_string(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<String>, McpDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_string(v).await,
        None => Ok(None),
    }
}

async fn next_opt_i32(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<i32>, McpDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_i32(v).await,
        None => Ok(None),
    }
}

async fn next_opt_f64(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<f64>, McpDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_f64(v).await,
        None => Ok(None),
    }
}

async fn next_opt_bool(
    iter: &mut <Row as IntoIterator>::IntoIter,
) -> Result<Option<bool>, McpDbError> {
    match iter.next() {
        Some(v) => hdb_value_to_opt_bool(v).await,
        None => Ok(None),
    }
}

async fn hdb_value_to_opt_string(val: HdbValue<'_>) -> Result<Option<String>, McpDbError> {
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

async fn hdb_value_to_opt_blob(val: HdbValue<'_>) -> Result<Option<Vec<u8>>, McpDbError> {
    let bytes = match val {
        HdbValue::NULL => return Ok(None),
        HdbValue::ASYNC_BLOB(blob) => blob.into_bytes().await?,
        HdbValue::BINARY(bytes) | HdbValue::DBSTRING(bytes) => bytes,
        HdbValue::STRING(s) => s.into_bytes(),
        HdbValue::STR(s) => s.as_bytes().to_vec(),
        HdbValue::ASYNC_CLOB(clob) => clob.into_string().await?.into_bytes(),
        HdbValue::ASYNC_NCLOB(nclob) => nclob.into_string().await?.into_bytes(),
        other => {
            return Err(McpDbError::Database(format!(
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

async fn hdb_value_to_opt_i64(val: HdbValue<'_>) -> Result<Option<i64>, McpDbError> {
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
                .map_err(|e| McpDbError::Database(format!("invalid integer {s:?}: {e}")))
        }
    }
}

async fn hdb_value_to_opt_i32(val: HdbValue<'_>) -> Result<Option<i32>, McpDbError> {
    match hdb_value_to_opt_i64(val).await? {
        Some(n) => i32::try_from(n)
            .map(Some)
            .map_err(|e| McpDbError::Database(format!("i32 overflow for {n}: {e}"))),
        None => Ok(None),
    }
}

async fn hdb_value_to_opt_f64(val: HdbValue<'_>) -> Result<Option<f64>, McpDbError> {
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
                .map_err(|e| McpDbError::Database(format!("invalid float {s:?}: {e}")))
        }
    }
}

async fn hdb_value_to_opt_bool(val: HdbValue<'_>) -> Result<Option<bool>, McpDbError> {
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
