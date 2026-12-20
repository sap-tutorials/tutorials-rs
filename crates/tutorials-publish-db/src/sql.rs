//! Pure, unit-testable SAP HANA SQL builders, 13-table concept digest probes,
//! and shared publish domain helpers.

use crate::error::PublishDbError;
use crate::models::RevertRecord;
use flate2::read::GzDecoder;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::sync::LazyLock;
use tutorials_shell::sha256_hex;

/// Advisory `JobLocks.jobName` used for content publishing.
pub const LOCK_NAME: &str = "content-publish";

/// Maximum items per `IN (...)` list or `MERGE INTO` chunk (HANA packet-cap safe ceiling).
pub const SQL_CHUNK_SIZE: usize = 500;

/// Maximum rows per `ContentFiles` BLOB batch insert (bounds peak memory).
pub const BLOB_BATCH_SIZE: usize = 50;

/// Convert a CDS namespace (e.g. `"com.sap.developers.ims"`) into its uppercase HANA table prefix
/// (e.g. `"COM_SAP_DEVELOPERS_IMS"`).
#[must_use]
pub fn table_prefix(namespace: &str) -> String {
    namespace.replace('.', "_").to_uppercase()
}

/// Validate that `namespace` contains only safe CDS identifier characters (`[A-Za-z0-9_.]`)
/// and return its HANA table prefix.
pub fn validated_table_prefix(namespace: &str) -> Result<String, PublishDbError> {
    if namespace.is_empty()
        || namespace.len() > 120
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        || namespace.starts_with('.')
        || namespace.ends_with('.')
        || namespace.contains("..")
    {
        return Err(PublishDbError::BadInput(format!(
            "invalid CDS namespace: {namespace:?}"
        )));
    }
    Ok(table_prefix(namespace))
}

/// Escape single quotes for safe SQL string literal interpolation (`'` -> `''`).
#[must_use]
pub fn escape_sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

/// Build comma-separated `?` placeholders for `count` positional parameters.
#[must_use]
pub fn placeholders(count: usize) -> String {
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

/// Zero-copy in-HANA carry-forward SQL (`INSERT INTO ... SELECT ... NOT EXISTS`).
///
/// Positional parameters: `(new_version, prev_version, new_version)`.
#[must_use]
pub fn build_carry_forward_sql(namespace: &str) -> String {
    let p = table_prefix(namespace);
    format!(
        r#"INSERT INTO "{p}_CONTENTFILES" ("VERSION", "SLUG", "CONTENT", "CONTENTHASH", "BODYHASH", "SIZEBYTES", "COMPRESSEDBYTES", "MIMETYPE", "SOURCECONTENT", "SOURCEHASH", "SOURCECOMMIT", "SOURCEREPO", "CREATEDAT", "MODIFIEDAT") SELECT CAST(? AS INTEGER), prev."SLUG", prev."CONTENT", prev."CONTENTHASH", prev."BODYHASH", prev."SIZEBYTES", prev."COMPRESSEDBYTES", prev."MIMETYPE", prev."SOURCECONTENT", prev."SOURCEHASH", prev."SOURCECOMMIT", prev."SOURCEREPO", CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP FROM "{p}_CONTENTFILES" prev WHERE prev."VERSION" = ? AND NOT EXISTS (SELECT 1 FROM "{p}_CONTENTFILES" cur WHERE cur."VERSION" = ? AND cur."SLUG" = prev."SLUG")"#
    )
}

/// Zero-copy in-HANA Option B dual-write into `ContentCurrent` (preserving `BODYHASH`).
///
/// Selects `"VERSION"` directly from `CONTENTFILES` (which is already typed `INTEGER` and
/// constrained by `WHERE "VERSION" = ?`) to avoid HANA inferring `NSTRING` for an untyped
/// `?` in a `SELECT` projection list.
///
/// Positional parameters: `(new_version, slug_1, ..., slug_N)`.
/// Returns an empty string when `slug_count == 0`.
#[must_use]
pub fn build_dual_write_current_sql(namespace: &str, slug_count: usize) -> String {
    if slug_count == 0 {
        return String::new();
    }
    let p = table_prefix(namespace);
    let in_list = placeholders(slug_count);
    format!(
        r#"UPSERT "{p}_CONTENTCURRENT" ("SLUG", "CONTENT", "CONTENTHASH", "BODYHASH", "SIZEBYTES", "COMPRESSEDBYTES", "MIMETYPE", "SOURCECONTENT", "SOURCEHASH", "SOURCECOMMIT", "SOURCEVERSION", "CREATEDAT", "MODIFIEDAT") SELECT "SLUG", "CONTENT", "CONTENTHASH", "BODYHASH", "SIZEBYTES", "COMPRESSEDBYTES", "MIMETYPE", "SOURCECONTENT", "SOURCEHASH", "SOURCECOMMIT", "VERSION", CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" IN ({in_list})"#
    )
}

/// Zero-copy in-HANA Option B dual-write into `ContentHistory` (preserving `BODYHASH`).
///
/// Positional parameters: `(new_version, slug_1, ..., slug_N)`.
/// Returns an empty string when `slug_count == 0`.
#[must_use]
pub fn build_dual_write_history_sql(namespace: &str, slug_count: usize) -> String {
    if slug_count == 0 {
        return String::new();
    }
    let p = table_prefix(namespace);
    let in_list = placeholders(slug_count);
    format!(
        r#"UPSERT "{p}_CONTENTHISTORY" ("VERSION", "SLUG", "ACTION", "CONTENT", "CONTENTHASH", "BODYHASH", "SIZEBYTES", "COMPRESSEDBYTES", "MIMETYPE", "SOURCECONTENT", "SOURCEHASH", "SOURCECOMMIT", "CREATEDAT", "MODIFIEDAT") SELECT "VERSION", "SLUG", 'WRITTEN', "CONTENT", "CONTENTHASH", "BODYHASH", "SIZEBYTES", "COMPRESSEDBYTES", "MIMETYPE", "SOURCECONTENT", "SOURCEHASH", "SOURCECOMMIT", CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP FROM "{p}_CONTENTFILES" WHERE "VERSION" = ? AND "SLUG" IN ({in_list})"#
    )
}

/// Verbatim HANA `MERGE INTO` template ported from
/// `packages/content/recompute-tutorial-progress-bulk-sql.js` (#382 Phase E, #600).
const BULK_RECOMPUTE_MERGE_SQL: &str = r#"
MERGE INTO "COM_SAP_DEVELOPERS_IMS_TASKRECORDS" AS "TGT"
USING (
  SELECT
    "BASE"."ID"             AS "TR_ID",
    "BASE"."PROGRESS"       AS "OLD_PROGRESS",
    "BASE"."STATUS"         AS "OLD_STATUS",
    "BASE"."COMPLETIONDATE" AS "OLD_COMPLETIONDATE",
    CASE
      WHEN "TU"."STEPCOUNT" IS NULL OR "TU"."STEPCOUNT" <= 0
        THEN "BASE"."PROGRESS"
      ELSE CAST(ROUND( (1.0 * COALESCE("C"."COMPLETED_COUNT", 0) / "TU"."STEPCOUNT") * 100 ) AS INTEGER)
    END AS "NEW_PROGRESS",
    CASE
      WHEN "TU"."STEPCOUNT" IS NULL OR "TU"."STEPCOUNT" <= 0
        THEN "BASE"."STATUS"
      WHEN COALESCE("C"."COMPLETED_COUNT", 0) >= "TU"."STEPCOUNT"
        THEN 'COMPLETED'
      ELSE 'IN_PROGRESS'
    END AS "NEW_STATUS"
  FROM "COM_SAP_DEVELOPERS_IMS_TASKRECORDS" "BASE"
  JOIN "COM_SAP_DEVELOPERS_IMS_TUTORIALS"  "TU" ON "TU"."LEGACYID" = "BASE"."TASKLEGACYID"
  LEFT JOIN (
    SELECT "SR"."USER_ID" AS "USER_ID",
           "ST"."TUTORIAL_ID" AS "TUTORIAL_ID",
           COUNT(DISTINCT "ST"."LEGACYID") AS "COMPLETED_COUNT"
    FROM "COM_SAP_DEVELOPERS_IMS_STEPS" "ST"
    JOIN "COM_SAP_DEVELOPERS_IMS_TASKRECORDS" "SR"
      ON "SR"."TASKLEGACYID" = "ST"."LEGACYID"
     AND "SR"."TASKTYPE"     = 'STEP'
     AND "SR"."STATUS"       = 'COMPLETED'
    WHERE "ST"."TUTORIAL_ID" IN ( :tutorialIds )
    GROUP BY "SR"."USER_ID", "ST"."TUTORIAL_ID"
  ) "C" ON "C"."USER_ID" = "BASE"."USER_ID" AND "C"."TUTORIAL_ID" = "TU"."ID"
  WHERE "BASE"."TASKTYPE" = 'TUTORIAL'
    AND "BASE"."STATUS" != 'SUPERSEDED'
    AND "TU"."ID" IN ( :tutorialIds )
) AS "SRC"
ON "TGT"."ID" = "SRC"."TR_ID"
WHEN MATCHED AND (
  ("SRC"."OLD_PROGRESS" IS NULL AND "SRC"."NEW_PROGRESS" IS NOT NULL)
  OR ("SRC"."OLD_PROGRESS" IS NOT NULL AND "SRC"."NEW_PROGRESS" IS NULL)
  OR ("SRC"."OLD_PROGRESS" != "SRC"."NEW_PROGRESS")
  OR ("SRC"."OLD_STATUS" IS NULL AND "SRC"."NEW_STATUS" IS NOT NULL)
  OR ("SRC"."OLD_STATUS" IS NOT NULL AND "SRC"."NEW_STATUS" IS NULL)
  OR ("SRC"."OLD_STATUS" != "SRC"."NEW_STATUS")
) THEN UPDATE SET
  "PROGRESS"       = "SRC"."NEW_PROGRESS",
  "STATUS"         = "SRC"."NEW_STATUS",
  "COMPLETIONDATE" = CASE
    WHEN "SRC"."NEW_STATUS" = 'COMPLETED' THEN COALESCE("SRC"."OLD_COMPLETIONDATE", CURRENT_UTCTIMESTAMP)
    ELSE NULL
  END,
  "MODIFIEDAT"     = CURRENT_UTCTIMESTAMP
"#;

/// Build the verbatim bulk progress recompute `MERGE INTO` SQL for a slice of tutorial UUIDs.
///
/// Filters out empty strings, escapes single quotes, and substitutes the list into both
/// `:tutorialIds` slots. Returns `None` if no non-empty IDs remain.
#[must_use]
pub fn build_bulk_progress_recompute_sql(tutorial_ids: &[String]) -> Option<String> {
    let cleaned: Vec<&str> = tutorial_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !id.is_empty())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let ids_lit = cleaned
        .iter()
        .map(|id| format!("'{}'", escape_sql_literal(id)))
        .collect::<Vec<_>>()
        .join(",");
    Some(BULK_RECOMPUTE_MERGE_SQL.replace(":tutorialIds", &ids_lit))
}

/// Chunk `tutorial_ids` into slices of at most `chunk_size` (defaulting to [`SQL_CHUNK_SIZE`]
/// when `chunk_size == 0`) and build one `MERGE INTO` statement per chunk.
#[must_use]
pub fn build_bulk_progress_recompute_sql_chunks(
    tutorial_ids: &[String],
    chunk_size: usize,
) -> Vec<String> {
    let size = if chunk_size == 0 {
        SQL_CHUNK_SIZE
    } else {
        chunk_size
    };
    let cleaned: Vec<String> = tutorial_ids
        .iter()
        .filter(|id| !id.is_empty())
        .cloned()
        .collect();
    cleaned
        .chunks(size)
        .filter_map(build_bulk_progress_recompute_sql)
        .collect()
}

/// Set-based HANA `MERGE INTO "{P}_TUTORIALBODYTEXT"` using a `DUMMY` union source.
///
/// Eliminates serial per-row `UPDATE`s (#2802 Finding 2).
/// Positional parameters: `(slug_1, body_text_1, ..., slug_N, body_text_N)`.
/// Returns an empty string when `count == 0`.
#[must_use]
pub fn build_body_texts_merge_sql(namespace: &str, count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    let p = table_prefix(namespace);
    let source = (0..count)
        .map(|_| r#"SELECT ? AS "SLUG", ? AS "BODYTEXT" FROM DUMMY"#)
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    format!(
        r#"MERGE INTO "{p}_TUTORIALBODYTEXT" AS "TGT" USING ({source}) AS "SRC" ON "TGT"."SLUG" = "SRC"."SLUG" WHEN MATCHED THEN UPDATE SET "BODYTEXT" = "SRC"."BODYTEXT", "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHEN NOT MATCHED THEN INSERT ("SLUG", "BODYTEXT", "CREATEDAT", "MODIFIEDAT") VALUES ("SRC"."SLUG", "SRC"."BODYTEXT", CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
    )
}

/// Set-based HANA `MERGE INTO "{P}_BRANCHSPECS"` using a `DUMMY` union source.
///
/// Note: matches the real HDI table name `entity BranchSpecs` in `db/schema.cds` and `db-qa/schema.cds`.
/// Positional parameters: `(slug_1, branch_points_json_1, skip_points_json_1, ...)`.
/// Returns an empty string when `count == 0`.
#[must_use]
pub fn build_branch_specs_merge_sql(namespace: &str, count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    let p = table_prefix(namespace);
    let source = (0..count)
        .map(|_| r#"SELECT ? AS "SLUG", ? AS "BRANCHPOINTS", ? AS "SKIPPOINTS" FROM DUMMY"#)
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    format!(
        r#"MERGE INTO "{p}_BRANCHSPECS" AS "TGT" USING ({source}) AS "SRC" ON "TGT"."SLUG" = "SRC"."SLUG" WHEN MATCHED THEN UPDATE SET "BRANCHPOINTS" = "SRC"."BRANCHPOINTS", "SKIPPOINTS" = "SRC"."SKIPPOINTS", "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHEN NOT MATCHED THEN INSERT ("SLUG", "BRANCHPOINTS", "SKIPPOINTS", "CREATEDAT", "MODIFIEDAT") VALUES ("SRC"."SLUG", "SRC"."BRANCHPOINTS", "SRC"."SKIPPOINTS", CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
    )
}

/// Set-based HANA `MERGE INTO "{P}_TUTORIALS"` keyed on `LOWER("SLUG")`.
///
/// Self-heals NULL `LEGACYID` via `COALESCE("TGT"."LEGACYID", "SRC"."LEGACYID")` while preserving
/// existing `LEGACYID` and `VISIBILITY` values when incoming `VISIBILITY` is NULL.
/// Positional parameters per row (12):
/// `(id, slug, title, description, average_time_to_complete, experience_tag, primary_tag, step_count, optional_steps, visibility, status, legacy_id)`.
/// Returns an empty string when `count == 0`.
#[must_use]
pub fn build_tutorials_merge_sql(namespace: &str, count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    let p = table_prefix(namespace);
    let source = (0..count)
        .map(|_| {
            r#"SELECT ? AS "ID", ? AS "SLUG", ? AS "TITLE", ? AS "DESCRIPTION", CAST(? AS INTEGER) AS "AVERAGETIMETOCOMPLETE", ? AS "EXPERIENCETAG", ? AS "PRIMARYTAG", CAST(? AS INTEGER) AS "STEPCOUNT", CAST(? AS INTEGER) AS "OPTIONALSTEPS", ? AS "VISIBILITY", ? AS "STATUS", CAST(? AS INTEGER) AS "LEGACYID" FROM DUMMY"#
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    format!(
        r#"MERGE INTO "{p}_TUTORIALS" AS "TGT" USING ({source}) AS "SRC" ON LOWER("TGT"."SLUG") = LOWER("SRC"."SLUG") WHEN MATCHED THEN UPDATE SET "TITLE" = "SRC"."TITLE", "DESCRIPTION" = "SRC"."DESCRIPTION", "AVERAGETIMETOCOMPLETE" = "SRC"."AVERAGETIMETOCOMPLETE", "EXPERIENCETAG" = "SRC"."EXPERIENCETAG", "PRIMARYTAG" = "SRC"."PRIMARYTAG", "STEPCOUNT" = "SRC"."STEPCOUNT", "OPTIONALSTEPS" = "SRC"."OPTIONALSTEPS", "VISIBILITY" = COALESCE("SRC"."VISIBILITY", "TGT"."VISIBILITY"), "STATUS" = COALESCE("SRC"."STATUS", 'ACTIVE'), "LEGACYID" = COALESCE("TGT"."LEGACYID", "SRC"."LEGACYID"), "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHEN NOT MATCHED THEN INSERT ("ID", "SLUG", "TITLE", "DESCRIPTION", "AVERAGETIMETOCOMPLETE", "EXPERIENCETAG", "PRIMARYTAG", "STEPCOUNT", "OPTIONALSTEPS", "VISIBILITY", "STATUS", "LEGACYID", "CREATEDAT", "MODIFIEDAT") VALUES ("SRC"."ID", "SRC"."SLUG", "SRC"."TITLE", "SRC"."DESCRIPTION", "SRC"."AVERAGETIMETOCOMPLETE", "SRC"."EXPERIENCETAG", "SRC"."PRIMARYTAG", "SRC"."STEPCOUNT", "SRC"."OPTIONALSTEPS", COALESCE("SRC"."VISIBILITY", 'LISTED'), COALESCE("SRC"."STATUS", 'ACTIVE'), "SRC"."LEGACYID", CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
    )
}

/// Set-based HANA `MERGE INTO "{P}_TUTORIALS"` for the minimal QA `Tutorials` schema
/// (`db-qa/schema.cds` — only `ID, SLUG, TITLE, STATUS, VISIBILITY`).
///
/// Positional parameters per row (5): `(id, slug, title, visibility, status)`.
#[must_use]
pub fn build_qa_tutorials_merge_sql(namespace: &str, count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    let p = table_prefix(namespace);
    let source = (0..count)
        .map(|_| {
            r#"SELECT ? AS "ID", ? AS "SLUG", ? AS "TITLE", ? AS "VISIBILITY", ? AS "STATUS" FROM DUMMY"#
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    format!(
        r#"MERGE INTO "{p}_TUTORIALS" AS "TGT" USING ({source}) AS "SRC" ON LOWER("TGT"."SLUG") = LOWER("SRC"."SLUG") WHEN MATCHED THEN UPDATE SET "TITLE" = "SRC"."TITLE", "VISIBILITY" = COALESCE("SRC"."VISIBILITY", "TGT"."VISIBILITY"), "STATUS" = COALESCE("SRC"."STATUS", 'ACTIVE'), "MODIFIEDAT" = CURRENT_UTCTIMESTAMP WHEN NOT MATCHED THEN INSERT ("ID", "SLUG", "TITLE", "VISIBILITY", "STATUS", "CREATEDAT", "MODIFIEDAT") VALUES ("SRC"."ID", "SRC"."SLUG", "SRC"."TITLE", COALESCE("SRC"."VISIBILITY", 'LISTED'), COALESCE("SRC"."STATUS", 'ACTIVE'), CURRENT_UTCTIMESTAMP, CURRENT_UTCTIMESTAMP)"#
    )
}

/// Definition of one table probe contributing to the 13-table `conceptInputDigest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConceptDigestProbe {
    /// Logical entity name hashed into the canonical digest string.
    pub logical_name: &'static str,
    /// `true` when the entity belongs to `${namespace}.external`.
    pub is_external: bool,
    /// Uppercase HANA table suffix appended after `{P}_` or `{P}_EXTERNAL_`.
    pub table_suffix: &'static str,
    /// Uppercase timestamp column probed with `MAX(...)`.
    pub ts_column: &'static str,
    /// Optional SQL `WHERE` predicate (without leading `WHERE`).
    pub where_clause: Option<&'static str>,
}

/// Exact 13 table/column/filter probes ported verbatim from `srv/lib/concept-input-digest.js`.
pub const CONCEPT_DIGEST_PROBES: &[ConceptDigestProbe] = &[
    ConceptDigestProbe {
        logical_name: "Concepts",
        is_external: false,
        table_suffix: "CONCEPTS",
        ts_column: "MODIFIEDAT",
        where_clause: Some(r#""PUBLISHEDAT" IS NOT NULL AND "STATUS" = 'ACTIVE'"#),
    },
    ConceptDigestProbe {
        logical_name: "ConceptEdges",
        is_external: false,
        table_suffix: "CONCEPTEDGES",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "TutorialConceptLinks",
        is_external: false,
        table_suffix: "TUTORIALCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "LearningJourneyConceptLinks",
        is_external: true,
        table_suffix: "LEARNINGJOURNEYCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "BlogPostConceptLinks",
        is_external: true,
        table_suffix: "BLOGPOSTCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "DiscoveryMissionConceptLinks",
        is_external: true,
        table_suffix: "DISCOVERYMISSIONCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "VideoConceptLinks",
        is_external: true,
        table_suffix: "VIDEOCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "ApiDocConceptLinks",
        is_external: true,
        table_suffix: "APIDOCCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "SampleConceptLinks",
        is_external: true,
        table_suffix: "SAMPLECONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "HelpDocConceptLinks",
        is_external: true,
        table_suffix: "HELPDOCCONCEPTLINKS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "HelpDocs",
        is_external: true,
        table_suffix: "HELPDOCS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "CommunityEventConceptLinks",
        is_external: true,
        table_suffix: "COMMUNITYEVENTCONCEPTLINKS",
        ts_column: "EXTRACTEDAT",
        where_clause: None,
    },
    ConceptDigestProbe {
        logical_name: "CommunityEvents",
        is_external: true,
        table_suffix: "COMMUNITYEVENTS",
        ts_column: "MODIFIEDAT",
        where_clause: None,
    },
];

/// Build the `SELECT MAX(...) AS "MX", COUNT(*) AS "N"` HANA SQL for a single [`ConceptDigestProbe`].
#[must_use]
pub fn build_concept_digest_probe_sql(namespace: &str, probe: &ConceptDigestProbe) -> String {
    let p = table_prefix(namespace);
    let table = if probe.is_external {
        format!("{p}_EXTERNAL_{}", probe.table_suffix)
    } else {
        format!("{p}_{}", probe.table_suffix)
    };
    let ts_col = probe.ts_column;
    match probe.where_clause {
        Some(filter) => {
            format!(
                r#"SELECT MAX("{ts_col}") AS "MX", COUNT(*) AS "N" FROM "{table}" WHERE {filter}"#
            )
        }
        None => format!(r#"SELECT MAX("{ts_col}") AS "MX", COUNT(*) AS "N" FROM "{table}""#),
    }
}

/// Canonicalize `(logical_name, max_timestamp_str, row_count)` probe results into the
/// SHA-256 hex `conceptInputDigest` matching `srv/lib/concept-input-digest.js#digestFromProbes`.
#[must_use]
pub fn compute_digest_from_probe_results(results: &[(String, String, i64)]) -> String {
    let mut sorted: Vec<(&str, &str, i64)> = results
        .iter()
        .map(|(name, max_ts, count)| (name.as_str(), max_ts.as_str(), *count))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let canon = sorted
        .into_iter()
        .map(|(name, max_ts, count)| format!("{name}:{max_ts}:{count}"))
        .collect::<Vec<_>>()
        .join("|");
    sha256_hex(canon.as_bytes())
}

/// Return the SQL statement that bumps the shared `kg:content-cache-generation` token
/// in `PLUGIN_CDS_CACHING_CACHESTORE` (matching `srv/cap-edge.toml` `[coherence]`).
#[must_use]
pub const fn build_bump_cache_generation_sql() -> &'static str {
    r#"UPSERT "PLUGIN_CDS_CACHING_CACHESTORE" ("ID", "VALUE") VALUES ('kg:content-cache-generation', ?) WITH PRIMARY KEY"#
}

// ---------------------------------------------------------------------------
// Shared pure domain helpers (used by both InMemoryPublishStore and HanaPublishStore)
// ---------------------------------------------------------------------------

/// Decompress a gzipped byte slice, returning `PublishDbError::BadInput` on malformed data.
pub fn gunzip_bytes(compressed: &[u8]) -> Result<Vec<u8>, PublishDbError> {
    let mut decoder = GzDecoder::new(compressed);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|err| PublishDbError::BadInput(format!("invalid gzip payload: {err}")))?;
    Ok(out)
}

/// Pure #672 no-revert detector matching `content-publish-session.js#detectReverts`.
///
/// - `incoming`: map of `slug -> incoming_source_hash` for freshly uploaded rows in `new_version`.
/// - `prior_history`: map of `slug -> Vec<source_hash>` ordered **newest-first** (`version DESC`)
///   across all versions `< new_version` with non-null `sourceHash`.
///
/// Returns detected reverts sorted deterministically by `slug`.
#[must_use]
pub fn detect_reverts_from_history(
    incoming: &HashMap<String, String>,
    prior_history: &HashMap<String, Vec<String>>,
) -> Vec<RevertRecord> {
    let mut slugs: Vec<&String> = incoming.keys().collect();
    slugs.sort();

    let mut rejected = Vec::new();
    for slug in slugs {
        let incoming_hash = &incoming[slug];
        let Some(history) = prior_history.get(slug) else {
            continue;
        };
        if history.is_empty() {
            continue;
        }
        // No-op republish fast-path: current ACTIVE state already matches incoming hash.
        if history[0] == *incoming_hash {
            continue;
        }
        // Find V_div — most recent prior entry whose hash differs from incoming.
        let Some(div_idx) = history.iter().position(|h| h != incoming_hash) else {
            continue;
        };
        // If incoming appears strictly older than V_div, it matches abandoned history -> revert.
        if history[div_idx + 1..].iter().any(|h| h == incoming_hash) {
            rejected.push(RevertRecord {
                slug: slug.clone(),
                previous_source_hash: history[div_idx].clone(),
                new_source_hash: incoming_hash.clone(),
            });
        }
    }
    rejected
}

/// URL-safe topic slugifier matching `packages/core/topic-slug.js#slugifyTopic`.
#[must_use]
pub fn slugify_topic(value: &str) -> String {
    static RE_NON_ALNUM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("valid regex"));
    let lower = value.to_lowercase();
    let replaced = RE_NON_ALNUM.replace_all(&lower, "-");
    replaced.trim_matches('-').to_owned()
}

/// Parsed hierarchical topic tag derived from `Tags.titlePath`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveTopicTag {
    pub title_path: String,
    pub facet: String,
    pub value: String,
    pub segments: Vec<String>,
    pub slug: String,
    pub label: String,
    pub tutorial_count: usize,
    pub concept_count: usize,
}

/// Raw live tag input before deterministic slug disambiguation.
#[derive(Debug, Clone)]
pub struct RawLiveTag {
    pub title_path: String,
    pub label: Option<String>,
    pub tutorial_count: usize,
    pub concept_count: usize,
}

/// Parse `Tags.titlePath` on `" : "` and `" / "` matching `packages/core/topic-slug.js#parseTitlePath`.
#[must_use]
pub fn parse_title_path(title_path: &str) -> (String, String, Vec<String>) {
    let (facet, value) = match title_path.find(" : ") {
        Some(idx) => (
            title_path[..idx].trim().to_owned(),
            title_path[idx + 3..].trim().to_owned(),
        ),
        None => (String::new(), title_path.trim().to_owned()),
    };
    let mut segments: Vec<String> = value
        .split(" / ")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        segments.push(value.clone());
    }
    (facet, value, segments)
}

/// Build the deterministic topic slug list matching `packages/core/topic-slug.js#buildTopicSlugMap`.
#[must_use]
pub fn build_topic_slug_map(mut raw_tags: Vec<RawLiveTag>) -> Vec<LiveTopicTag> {
    raw_tags.sort_by(|a, b| a.title_path.cmp(&b.title_path));
    let mut seen_slugs: HashSet<String> = HashSet::with_capacity(raw_tags.len());
    let mut out = Vec::with_capacity(raw_tags.len());

    for raw in raw_tags {
        let (facet, value, segments) = parse_title_path(&raw.title_path);
        let base = slugify_topic(&raw.title_path);
        let mut slug = base.clone();
        let mut n = 2usize;
        while seen_slugs.contains(&slug) {
            slug = format!("{base}-{n}");
            n += 1;
        }
        seen_slugs.insert(slug.clone());

        let label = raw
            .label
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| segments.last().cloned().unwrap_or_default());

        out.push(LiveTopicTag {
            title_path: raw.title_path,
            facet,
            value,
            segments,
            slug,
            label,
            tutorial_count: raw.tutorial_count,
            concept_count: raw.concept_count,
        });
    }
    out
}

/// Convert `Tags.titlePath` into legacy IMS markdown format (`packages/core/tag-md-format.js`).
#[must_use]
pub fn title_path_to_md_format(title_path: &str) -> String {
    if title_path.is_empty() {
        return String::new();
    }
    let normalize = |seg: &str| -> String {
        seg.trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect()
    };
    let parts: Vec<&str> = title_path.split([':', '/']).collect();
    if parts.len() == 1 {
        normalize(parts[0])
    } else {
        format!(
            "{}>{}",
            normalize(parts[0]),
            normalize(parts[parts.len() - 1])
        )
    }
}

/// Map `HelpDocs.source` codes to human-readable labels (`packages/core/published-concepts-query.js`).
#[must_use]
pub fn help_doc_source_label(source: &str) -> String {
    match source {
        "architecture-sap-com" => "Architecture Center".to_owned(),
        "btp-ai-bp" => "BTP AI Best Practices".to_owned(),
        "cap-cloud-sap" => "CAP".to_owned(),
        "help-sap-com" => "SAP Help".to_owned(),
        "ui5-sap-com" => "UI5".to_owned(),
        other => other.to_owned(),
    }
}

/// Map Discovery Center mission category short codes to English labels
/// (`packages/kg/discovery-mission-categories.js`).
#[must_use]
pub fn discovery_category_label(slug: &str) -> Option<String> {
    let trimmed = slug.trim();
    if trimmed.is_empty() {
        return None;
    }
    let label = match trimmed {
        "onboard" => "Onboarding".to_owned(),
        "intgn" => "Integration".to_owned(),
        "develop" => "Development".to_owned(),
        "extend" => "Extension".to_owned(),
        "analyze" => "Analytics".to_owned(),
        "automate" => "Automation".to_owned(),
        "secure" => "Security".to_owned(),
        "migrate" => "Migration".to_owned(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        }
    };
    Some(label)
}

/// Extract a GitHub login from a frontmatter `author_profile` URL or raw handle.
#[must_use]
pub fn extract_github_login_from_profile(profile: &str) -> Option<String> {
    let trimmed = profile.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("github.com/"))
    {
        let login = rest.split('/').next().unwrap_or("").trim();
        if !login.is_empty() {
            return Some(login.to_owned());
        }
        return None;
    }
    // Raw handle (no URL scheme or spaces).
    if !trimmed.contains("://") && !trimmed.contains('/') && !trimmed.contains(' ') {
        return Some(trimmed.trim_start_matches('@').to_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_prefix_uppercases_and_replaces_dots() {
        assert_eq!(
            table_prefix("com.sap.developers.ims"),
            "COM_SAP_DEVELOPERS_IMS"
        );
        assert_eq!(
            table_prefix("com.sap.developers.ims.qa"),
            "COM_SAP_DEVELOPERS_IMS_QA"
        );
    }

    #[test]
    fn validated_table_prefix_rejects_injection() {
        assert!(validated_table_prefix("com.sap.developers.ims").is_ok());
        assert!(validated_table_prefix("").is_err());
        assert!(validated_table_prefix("com..sap").is_err());
        assert!(validated_table_prefix("com.sap; DROP TABLE X").is_err());
    }

    #[test]
    fn carry_forward_sql_is_zero_copy_and_preserves_all_columns() {
        let sql = build_carry_forward_sql("com.sap.developers.ims");
        assert!(sql.starts_with(r#"INSERT INTO "COM_SAP_DEVELOPERS_IMS_CONTENTFILES""#));
        assert!(sql.contains(r#""BODYHASH""#));
        assert!(sql.contains(r#"prev."BODYHASH""#));
        assert!(sql.contains(
            r#"prev."SOURCECONTENT", prev."SOURCEHASH", prev."SOURCECOMMIT", prev."SOURCEREPO""#
        ));
        assert!(sql.contains("NOT EXISTS (SELECT 1 FROM \"COM_SAP_DEVELOPERS_IMS_CONTENTFILES\" cur WHERE cur.\"VERSION\" = ? AND cur.\"SLUG\" = prev.\"SLUG\")"));
        assert_eq!(sql.matches('?').count(), 3);
    }

    #[test]
    fn dual_write_current_and_history_sql_preserve_body_hash() {
        assert!(build_dual_write_current_sql("com.sap.developers.ims", 0).is_empty());
        assert!(build_dual_write_history_sql("com.sap.developers.ims", 0).is_empty());

        let cur = build_dual_write_current_sql("com.sap.developers.ims", 3);
        assert!(cur.starts_with(r#"UPSERT "COM_SAP_DEVELOPERS_IMS_CONTENTCURRENT""#));
        assert!(cur.contains(r#""BODYHASH""#));
        assert!(cur.contains(r#""SOURCEVERSION""#));
        assert!(cur.contains(r#"WHERE "VERSION" = ? AND "SLUG" IN (?, ?, ?)"#));
        assert!(!cur.contains("WITH PRIMARY KEY"));
        assert_eq!(cur.matches('?').count(), 4);

        let hist = build_dual_write_history_sql("com.sap.developers.ims.qa", 2);
        assert!(hist.starts_with(r#"UPSERT "COM_SAP_DEVELOPERS_IMS_QA_CONTENTHISTORY""#));
        assert!(hist.contains(
            r#"SELECT "VERSION", "SLUG", 'WRITTEN', "CONTENT", "CONTENTHASH", "BODYHASH""#
        ));
        assert!(hist.contains(r#"WHERE "VERSION" = ? AND "SLUG" IN (?, ?)"#));
        assert!(!hist.contains("WITH PRIMARY KEY"));
        assert_eq!(hist.matches('?').count(), 3);
    }

    #[test]
    fn bulk_progress_recompute_sql_escapes_quotes_and_excludes_superseded() {
        assert!(build_bulk_progress_recompute_sql(&[]).is_none());
        assert!(build_bulk_progress_recompute_sql(&["".into()]).is_none());

        let ids = vec!["uuid-1".to_owned(), "bad'id".to_owned(), String::new()];
        let sql = build_bulk_progress_recompute_sql(&ids).unwrap();
        assert!(sql.contains(r#"MERGE INTO "COM_SAP_DEVELOPERS_IMS_TASKRECORDS" AS "TGT""#));
        assert!(sql.contains(r#"AND "BASE"."STATUS" != 'SUPERSEDED'"#));
        assert!(!sql.contains(":tutorialIds"));
        assert_eq!(sql.matches("'uuid-1','bad''id'").count(), 2);

        let many: Vec<String> = (0..1005).map(|i| format!("id-{i}")).collect();
        let chunks = build_bulk_progress_recompute_sql_chunks(&many, 500);
        assert_eq!(chunks.len(), 3);
    }

    #[test]
    fn body_texts_branch_specs_and_tutorials_merge_sql_use_dummy_union() {
        assert!(build_body_texts_merge_sql("com.sap.developers.ims", 0).is_empty());
        let bt = build_body_texts_merge_sql("com.sap.developers.ims", 2);
        assert!(bt.starts_with(r#"MERGE INTO "COM_SAP_DEVELOPERS_IMS_TUTORIALBODYTEXT" AS "TGT""#));
        assert_eq!(
            bt.matches(r#"SELECT ? AS "SLUG", ? AS "BODYTEXT" FROM DUMMY"#)
                .count(),
            2
        );
        assert_eq!(bt.matches(" UNION ALL ").count(), 1);
        assert_eq!(bt.matches('?').count(), 4);

        let bs = build_branch_specs_merge_sql("com.sap.developers.ims", 2);
        assert!(bs.starts_with(r#"MERGE INTO "COM_SAP_DEVELOPERS_IMS_BRANCHSPECS" AS "TGT""#));
        assert_eq!(
            bs.matches(r#"SELECT ? AS "SLUG", ? AS "BRANCHPOINTS", ? AS "SKIPPOINTS" FROM DUMMY"#)
                .count(),
            2
        );
        assert_eq!(bs.matches('?').count(), 6);

        let tu = build_tutorials_merge_sql("com.sap.developers.ims", 2);
        assert!(tu.starts_with(r#"MERGE INTO "COM_SAP_DEVELOPERS_IMS_TUTORIALS" AS "TGT""#));
        assert!(tu.contains(r#"ON LOWER("TGT"."SLUG") = LOWER("SRC"."SLUG")"#));
        assert!(tu.contains(r#""LEGACYID" = COALESCE("TGT"."LEGACYID", "SRC"."LEGACYID")"#));
        assert_eq!(tu.matches('?').count(), 24);
    }

    #[test]
    fn concept_digest_probes_match_exact_13_tables_and_hash_canonically() {
        assert_eq!(CONCEPT_DIGEST_PROBES.len(), 13);

        // Verify key special cases from srv/lib/concept-input-digest.js:
        let concepts = CONCEPT_DIGEST_PROBES
            .iter()
            .find(|p| p.logical_name == "Concepts")
            .unwrap();
        let concepts_sql = build_concept_digest_probe_sql("com.sap.developers.ims", concepts);
        assert_eq!(
            concepts_sql,
            r#"SELECT MAX("MODIFIEDAT") AS "MX", COUNT(*) AS "N" FROM "COM_SAP_DEVELOPERS_IMS_CONCEPTS" WHERE "PUBLISHEDAT" IS NOT NULL AND "STATUS" = 'ACTIVE'"#
        );

        let ce_links = CONCEPT_DIGEST_PROBES
            .iter()
            .find(|p| p.logical_name == "CommunityEventConceptLinks")
            .unwrap();
        let ce_sql = build_concept_digest_probe_sql("com.sap.developers.ims", ce_links);
        assert_eq!(
            ce_sql,
            r#"SELECT MAX("EXTRACTEDAT") AS "MX", COUNT(*) AS "N" FROM "COM_SAP_DEVELOPERS_IMS_EXTERNAL_COMMUNITYEVENTCONCEPTLINKS""#
        );

        // Hash canonicalization is order-independent and matches `name:max:count` joined by `|`.
        let r1 = vec![
            ("Concepts".to_owned(), "2026-12-01T00:00:00Z".to_owned(), 42),
            ("ApiDocConceptLinks".to_owned(), String::new(), 0),
        ];
        let r2 = vec![r1[1].clone(), r1[0].clone()];
        let expected = sha256_hex(b"ApiDocConceptLinks::0|Concepts:2026-12-01T00:00:00Z:42");
        assert_eq!(compute_digest_from_probe_results(&r1), expected);
        assert_eq!(compute_digest_from_probe_results(&r2), expected);
    }

    #[test]
    fn bump_cache_generation_sql_matches_exact_contract() {
        assert_eq!(
            build_bump_cache_generation_sql(),
            r#"UPSERT "PLUGIN_CDS_CACHING_CACHESTORE" ("ID", "VALUE") VALUES ('kg:content-cache-generation', ?) WITH PRIMARY KEY"#
        );
    }

    #[test]
    fn topic_slug_and_md_format_match_js_ports() {
        assert_eq!(
            slugify_topic("Software Product : Enterprise Management / SAP S 4HANA"),
            "software-product-enterprise-management-sap-s-4hana"
        );
        assert_eq!(
            title_path_to_md_format("Path : Second path / Third Long (Path)"),
            "path>third-long--path-"
        );
        assert_eq!(title_path_to_md_format("Path"), "path");
    }

    #[test]
    fn revert_detector_handles_reverts_noop_and_forward_progress() {
        let mut incoming = HashMap::new();
        incoming.insert("reverted".into(), "A".into());
        incoming.insert("noop-multi-flip".into(), "X".into());
        incoming.insert("forward".into(), "C".into());
        incoming.insert("fresh".into(), "Z".into());

        let mut history = HashMap::new();
        // v2=B, v1=A -> incoming A is a revert!
        history.insert("reverted".into(), vec!["B".into(), "A".into()]);
        // v4=X, v3=X, v2=Y, v1=X -> current is already X -> NOT a revert!
        history.insert(
            "noop-multi-flip".into(),
            vec!["X".into(), "X".into(), "Y".into(), "X".into()],
        );
        // v2=B, v1=A -> incoming C is brand new -> NOT a revert!
        history.insert("forward".into(), vec!["B".into(), "A".into()]);

        let reverts = detect_reverts_from_history(&incoming, &history);
        assert_eq!(
            reverts,
            vec![RevertRecord {
                slug: "reverted".into(),
                previous_source_hash: "B".into(),
                new_source_hash: "A".into(),
            }]
        );
    }

    #[test]
    fn github_login_category_and_source_helpers_match_js() {
        assert_eq!(
            extract_github_login_from_profile("https://github.com/jung-thomas/"),
            Some("jung-thomas".to_owned())
        );
        assert_eq!(
            extract_github_login_from_profile("@djadams-sap"),
            Some("djadams-sap".to_owned())
        );
        assert_eq!(extract_github_login_from_profile("   "), None);

        assert_eq!(help_doc_source_label("cap-cloud-sap"), "CAP");
        assert_eq!(
            help_doc_source_label("architecture-sap-com"),
            "Architecture Center"
        );
        assert_eq!(
            discovery_category_label("intgn").as_deref(),
            Some("Integration")
        );
        assert_eq!(
            discovery_category_label("custom").as_deref(),
            Some("Custom")
        );
        assert_eq!(discovery_category_label(""), None);
    }

    #[test]
    fn topic_slug_map_disambiguates_collisions_deterministically() {
        let map = build_topic_slug_map(vec![
            RawLiveTag {
                title_path: "Topic : Foo / Bar".into(),
                label: None,
                tutorial_count: 3,
                concept_count: 1,
            },
            RawLiveTag {
                title_path: "Topic : Foo - Bar".into(),
                label: Some("Foo Bar".into()),
                tutorial_count: 2,
                concept_count: 0,
            },
        ]);
        assert_eq!(map.len(), 2);
        assert_eq!(map[0].slug, "topic-foo-bar");
        assert_eq!(map[1].slug, "topic-foo-bar-2");
    }

    #[test]
    fn publish_config_defaults_and_camel_case_serde() {
        let cfg = crate::models::PublishConfig::default();
        assert_eq!(cfg.namespace, "com.sap.developers.ims");
        assert_eq!(cfg.lock_ttl_secs, 1800);
        assert!(cfg.is_public_namespace());
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"deltaWrite\":false"));
        assert!(json.contains("\"deltaSkipCarryForward\":false"));
        assert!(json.contains("\"lockTtlSecs\":1800"));
        let back: crate::models::PublishConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }
}
