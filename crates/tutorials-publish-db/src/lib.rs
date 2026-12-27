//! Set-based SAP HANA publish session persistence, zero-copy carry-forward/dual-write,
//! 13-table concept input digest, catalog queries, and offline in-memory store.

pub mod error;
pub mod hana;
pub mod memory;
pub mod models;
pub mod sql;
pub mod store;

pub use error::{PublishDbError, Result};
pub use hana::HanaPublishStore;
pub use memory::{InMemoryPublishStore, StoredMemoryBlob};
pub use models::{
    AppendBatchInput, AppendBatchOutput, BeginSessionInput, BeginSessionOutput, CommitSessionInput,
    CommitSessionOutput, DEFAULT_LOCK_TTL_SECS, DEFAULT_NAMESPACE, FileEntry, PriorManifestTokens,
    PublishConfig, PublishMonitorLogEntry, PublishMonitorRunInput, PublishTimingPhase,
    RepoCatalogEntry, RevertRecord, SeoFeedRows, SeoSlugRow, SeoTutorialRow, StepMetadata,
    TutorialMetadataInput, build_preview_urls_json, is_contribution_repo,
};
pub use sql::{
    BLOB_BATCH_SIZE, CONCEPT_DIGEST_PROBES, ConceptDigestProbe, LOCK_NAME, LiveTopicTag,
    RawLiveTag, SQL_CHUNK_SIZE, build_body_texts_merge_sql, build_branch_specs_merge_sql,
    build_bulk_progress_recompute_sql, build_bulk_progress_recompute_sql_chunks,
    build_bump_cache_generation_sql, build_carry_forward_sql, build_concept_digest_probe_sql,
    build_dual_write_current_sql, build_dual_write_history_sql, build_qa_tutorials_merge_sql,
    build_topic_slug_map, build_tutorials_merge_sql, compute_digest_from_probe_results,
    detect_reverts_from_history, discovery_category_label, escape_sql_literal,
    extract_github_login_from_profile, gunzip_bytes, help_doc_source_label, parse_title_path,
    placeholders, slugify_topic, table_prefix, title_path_to_md_format, validated_table_prefix,
};
pub use store::PublishStore;
