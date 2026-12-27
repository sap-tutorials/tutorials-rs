//! Async [`PublishStore`] trait abstracting SAP HANA and offline in-memory publish persistence.

use crate::error::PublishDbError;
use crate::models::{
    AppendBatchInput, AppendBatchOutput, BeginSessionInput, BeginSessionOutput, CommitSessionInput,
    CommitSessionOutput, PriorManifestTokens, PublishConfig, PublishMonitorRunInput,
    RepoCatalogEntry, SeoFeedRows,
};
use async_trait::async_trait;
use std::collections::HashMap;
use tutorials_catalog_html::{ChannelDetailInput, ConceptInput, PriorHashEntry, TopicDetailInput};
use tutorials_shell::ParsedShell;

/// Persistence boundary for chunked content publish sessions and server-side catalog rendering.
#[async_trait]
pub trait PublishStore: Send + Sync {
    /// Return the store's active [`PublishConfig`].
    fn config(&self) -> &PublishConfig;

    /// Acquire the `content-publish` advisory lock and create a new `PUBLISHING` manifest row.
    async fn begin_session(
        &self,
        input: BeginSessionInput,
    ) -> Result<BeginSessionOutput, PublishDbError>;

    /// Append gzipped HTML/source BLOBs, tutorial metadata, body texts, and branch specs to an open session.
    async fn append_batch(
        &self,
        input: AppendBatchInput,
    ) -> Result<AppendBatchOutput, PublishDbError>;

    /// Load and parse the currently-ACTIVE `__shell__` HTML document, if any.
    async fn load_active_shell(&self) -> Result<Option<(i32, ParsedShell)>, PublishDbError>;

    /// Load and parse a `__shell__` HTML document appended into an open `PUBLISHING` session,
    /// allowing render phases to compose against a newly uploaded shell before commit.
    async fn load_session_shell(
        &self,
        _session_id: &str,
    ) -> Result<Option<(i32, ParsedShell)>, PublishDbError> {
        Ok(None)
    }

    /// Load stored `contentHash` and `bodyHash` values for all active slugs starting with `prefix`.
    async fn load_prior_hashes(
        &self,
        prefix: &str,
    ) -> Result<HashMap<String, PriorHashEntry>, PublishDbError>;

    /// Load active manifest version, `conceptPhaseToken`, and `shellHash` for phase-skip checks.
    async fn load_prior_manifest_tokens(&self) -> Result<PriorManifestTokens, PublishDbError>;

    /// Compute the 13-table SHA-256 `conceptInputDigest` matching `srv/lib/concept-input-digest.js`.
    async fn compute_concept_input_digest(&self) -> Result<String, PublishDbError>;

    /// Load all published concepts and their joined Knowledge Graph / external resource links.
    async fn load_published_concepts(&self) -> Result<Vec<ConceptInput>, PublishDbError>;

    /// Load all live topic tag detail payloads (tutorials, concepts, related tags, related channels).
    async fn load_live_topics(&self) -> Result<Vec<TopicDetailInput>, PublishDbError>;

    /// Load all published external channel detail payloads with enriched topic crosswalk rows.
    async fn load_published_channels(&self) -> Result<Vec<ChannelDetailInput>, PublishDbError>;

    /// Finalize an open publish session: revert check, carry-forward, Option B dual-write, atomic flip.
    async fn commit_session(
        &self,
        input: CommitSessionInput,
    ) -> Result<CommitSessionOutput, PublishDbError>;

    /// Abort an open publish session (idempotent) and release the `content-publish` advisory lock.
    async fn abort_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<(), PublishDbError>;

    /// Load a sample active Hugo-rendered tutorial HTML from `ContentCurrent` so zero-Hugo
    /// `tutorials-renderer` discovers the exact live deployed `rich-media.min.<hash>.css`
    /// and fingerprinted Vue island paths without hardcoding hashes.
    async fn load_reference_tutorial_html(&self) -> Result<Option<String>, PublishDbError> {
        Ok(None)
    }

    /// Load up to `limit` active, publicly visible related tutorials for the Related Tutorials rail.
    async fn load_related_tutorials(
        &self,
        _slug: &str,
        _primary_tag: Option<&str>,
        _limit: usize,
    ) -> Result<Vec<(String, String, Option<u32>)>, PublishDbError> {
        Ok(Vec::new())
    }

    /// Load active, publicly visible catalog rows directly from HANA for `< 200ms`
    /// `sitemap.xml`, `llms.txt`, and `llms-full.txt` generation (#3530).
    async fn load_seo_feed_rows(&self) -> Result<SeoFeedRows, PublishDbError> {
        Ok(SeoFeedRows::default())
    }

    /// Upsert a `ContentPublishRuns` row (by `githubRunId`) and append `ContentPublishRunLogs`
    /// so Admin-UI Content Publish Monitor and SAGE reflect server-side webhook rebuilds (#3447).
    async fn record_publish_monitor_run(
        &self,
        _input: PublishMonitorRunInput,
    ) -> Result<String, PublishDbError> {
        Ok(String::new())
    }

    /// Load existing `RepoCatalog` ownership rows keyed by lowercase slug.
    async fn load_repo_catalog_entries(
        &self,
        _slugs: &[String],
    ) -> Result<HashMap<String, RepoCatalogEntry>, PublishDbError> {
        Ok(HashMap::new())
    }

    /// Verify underlying storage connectivity.
    async fn health_check(&self) -> Result<(), PublishDbError>;
}
