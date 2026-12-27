//! Complete offline [`InMemoryPublishStore`] implementing [`PublishStore`] for deterministic unit
//! and integration tests without SAP HANA.

use crate::error::PublishDbError;
use crate::models::{
    AppendBatchInput, AppendBatchOutput, BeginSessionInput, BeginSessionOutput, CommitSessionInput,
    CommitSessionOutput, PriorManifestTokens, PublishConfig, PublishMonitorRunInput,
    RepoCatalogEntry, RevertRecord, TutorialMetadataInput, is_contribution_repo,
};
use crate::sql::{
    CONCEPT_DIGEST_PROBES, LOCK_NAME, compute_digest_from_probe_results,
    detect_reverts_from_history, gunzip_bytes,
};
use crate::store::PublishStore;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use tutorials_catalog_html::{ChannelDetailInput, ConceptInput, PriorHashEntry, TopicDetailInput};
use tutorials_shell::{ParsedShell, SHELL_SLUG, parse_shell, sha256_hex, shell_hash};
use uuid::Uuid;

/// Stored content row inside [`InMemoryPublishStore`] (mirrors `ContentFiles` / `ContentCurrent` / `ContentHistory`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMemoryBlob {
    pub slug: String,
    pub version: i32,
    pub gzipped_html: Vec<u8>,
    pub content_hash: String,
    pub body_hash: Option<String>,
    pub size_bytes: usize,
    pub compressed_bytes: usize,
    pub mime_type: String,
    pub gzipped_source: Option<Vec<u8>>,
    pub source_hash: Option<String>,
    pub source_commit: Option<String>,
    pub source_repo: Option<String>,
    pub action: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ManifestStatus {
    Publishing,
    Active,
    Superseded,
    Failed,
}

#[derive(Debug, Clone)]
struct ManifestRow {
    version: i32,
    status: ManifestStatus,
    trigger: String,
    file_count: usize,
    total_size_bytes: u64,
    publish_duration_ms: u64,
    pipeline_token: Option<String>,
    concept_phase_token: Option<String>,
}

#[derive(Debug, Clone)]
struct LockEntry {
    locked_by: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct MemoryState {
    locks: HashMap<String, LockEntry>,
    manifests: HashMap<i32, ManifestRow>,
    session_to_version: HashMap<String, i32>,
    /// `(version, slug) -> StoredMemoryBlob`
    content_files: HashMap<(i32, String), StoredMemoryBlob>,
    /// `slug -> StoredMemoryBlob` (Option B mutable table)
    content_current: HashMap<String, StoredMemoryBlob>,
    /// `(version, slug) -> StoredMemoryBlob` (Option B append-only history)
    content_history: HashMap<(i32, String), StoredMemoryBlob>,
    /// Stored metadata keyed by lowercase slug.
    tutorials: HashMap<String, TutorialMetadataInput>,
    body_texts: HashMap<String, String>,
    branch_specs: HashMap<String, serde_json::Value>,
    /// Seeded catalog datasets for server-side rendering tests.
    concepts: Vec<ConceptInput>,
    topics: Vec<TopicDetailInput>,
    channels: Vec<ChannelDetailInput>,
    repo_catalog: HashMap<String, RepoCatalogEntry>,
    concept_digest_override: Option<String>,
    cache_generation: u64,
    publish_monitor_runs: Vec<PublishMonitorRunInput>,
}

impl MemoryState {
    fn active_manifest(&self) -> Option<&ManifestRow> {
        self.manifests
            .values()
            .filter(|m| m.status == ManifestStatus::Active)
            .max_by_key(|m| m.version)
    }

    fn next_version(&self) -> i32 {
        self.manifests.keys().copied().max().unwrap_or(0) + 1
    }

    fn resolve_active_shell_blob(&self, delta_read: bool) -> Option<(i32, &StoredMemoryBlob)> {
        let active = self.active_manifest()?;
        if delta_read && let Some(cur) = self.content_current.get(SHELL_SLUG) {
            return Some((active.version, cur));
        }
        self.content_files
            .get(&(active.version, SHELL_SLUG.to_owned()))
            .map(|b| (active.version, b))
    }
}

/// Thread-safe, cloneable in-memory [`PublishStore`] backed by `tokio::sync::RwLock`.
#[derive(Debug, Clone)]
pub struct InMemoryPublishStore {
    config: PublishConfig,
    state: Arc<RwLock<MemoryState>>,
}

impl Default for InMemoryPublishStore {
    fn default() -> Self {
        Self::new(PublishConfig::default())
    }
}

impl InMemoryPublishStore {
    /// Create an empty [`InMemoryPublishStore`] with the given [`PublishConfig`].
    #[must_use]
    pub fn new(config: PublishConfig) -> Self {
        Self {
            config,
            state: Arc::new(RwLock::new(MemoryState::default())),
        }
    }

    /// Seed published concepts returned by [`PublishStore::load_published_concepts`].
    pub async fn seed_concepts(&self, concepts: Vec<ConceptInput>) {
        self.state.write().await.concepts = concepts;
    }

    /// Seed live topics returned by [`PublishStore::load_live_topics`].
    pub async fn seed_topics(&self, topics: Vec<TopicDetailInput>) {
        self.state.write().await.topics = topics;
    }

    /// Seed published channels returned by [`PublishStore::load_published_channels`].
    pub async fn seed_channels(&self, channels: Vec<ChannelDetailInput>) {
        self.state.write().await.channels = channels;
    }

    /// Seed `RepoCatalog` ownership entries keyed by lowercase slug.
    pub async fn seed_repo_catalog(&self, entries: Vec<RepoCatalogEntry>) {
        let mut st = self.state.write().await;
        for entry in entries {
            st.repo_catalog
                .insert(entry.slug.trim().to_ascii_lowercase(), entry);
        }
    }

    /// Override the digest returned by [`PublishStore::compute_concept_input_digest`].
    pub async fn seed_concept_digest(&self, digest: impl Into<String>) {
        self.state.write().await.concept_digest_override = Some(digest.into());
    }

    /// Seed an ACTIVE manifest at `version` containing the gzipped `__shell__` HTML document.
    pub async fn seed_shell(&self, version: i32, raw_shell_html: &str) {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(raw_shell_html.as_bytes())
            .expect("gzip write to Vec never fails");
        let gzipped = encoder.finish().expect("gzip finish to Vec never fails");
        let content_hash = sha256_hex(raw_shell_html.as_bytes());

        let blob = StoredMemoryBlob {
            slug: SHELL_SLUG.to_owned(),
            version,
            gzipped_html: gzipped.clone(),
            content_hash,
            body_hash: None,
            size_bytes: raw_shell_html.len(),
            compressed_bytes: gzipped.len(),
            mime_type: "text/html".to_owned(),
            gzipped_source: None,
            source_hash: None,
            source_commit: None,
            source_repo: None,
            action: Some("WRITTEN".to_owned()),
        };

        let mut st = self.state.write().await;
        for m in st.manifests.values_mut() {
            if m.status == ManifestStatus::Active && m.version != version {
                m.status = ManifestStatus::Superseded;
            }
        }
        let session_id = Uuid::new_v4().to_string();
        st.session_to_version.insert(session_id.clone(), version);
        st.manifests.insert(
            version,
            ManifestRow {
                version,
                status: ManifestStatus::Active,
                trigger: "seed".to_owned(),
                file_count: 1,
                total_size_bytes: raw_shell_html.len() as u64,
                publish_duration_ms: 0,
                pipeline_token: None,
                concept_phase_token: None,
            },
        );
        st.content_files
            .insert((version, SHELL_SLUG.to_owned()), blob.clone());
        if self.config.delta_write || self.config.delta_read {
            st.content_current.insert(SHELL_SLUG.to_owned(), blob);
        }
    }

    /// Force the current `content-publish` advisory lock into an expired state (for testing lock takeover).
    pub async fn expire_lock(&self) {
        let mut st = self.state.write().await;
        if let Some(lock) = st.locks.get_mut(LOCK_NAME) {
            lock.expires_at = Utc::now() - Duration::seconds(10);
        }
    }

    /// Inspect a blob from the currently-ACTIVE `ContentFiles` version.
    pub async fn get_active_blob(&self, slug: &str) -> Option<StoredMemoryBlob> {
        let st = self.state.read().await;
        let active = st.active_manifest()?;
        st.content_files
            .get(&(active.version, slug.to_owned()))
            .cloned()
    }

    /// Inspect a blob from the Option B `ContentCurrent` table.
    pub async fn get_current_blob(&self, slug: &str) -> Option<StoredMemoryBlob> {
        self.state.read().await.content_current.get(slug).cloned()
    }

    /// Inspect all Option B `ContentHistory` rows written for `version`.
    pub async fn get_history_blobs(&self, version: i32) -> Vec<StoredMemoryBlob> {
        let st = self.state.read().await;
        let mut rows: Vec<StoredMemoryBlob> = st
            .content_history
            .iter()
            .filter(|((v, _), _)| *v == version)
            .map(|(_, b)| b.clone())
            .collect();
        rows.sort_by(|a, b| a.slug.cmp(&b.slug));
        rows
    }

    /// Inspect stored tutorial metadata for a lowercase `slug`.
    pub async fn get_tutorial_metadata(&self, slug: &str) -> Option<TutorialMetadataInput> {
        self.state
            .read()
            .await
            .tutorials
            .get(&slug.to_lowercase())
            .cloned()
    }

    /// Inspect stored body text for `slug`.
    pub async fn get_body_text(&self, slug: &str) -> Option<String> {
        self.state.read().await.body_texts.get(slug).cloned()
    }

    /// Inspect stored branch spec for `slug`.
    pub async fn get_branch_spec(&self, slug: &str) -> Option<serde_json::Value> {
        self.state.read().await.branch_specs.get(slug).cloned()
    }

    /// Return the current in-memory cache generation counter (bumped on every commit).
    pub async fn cache_generation(&self) -> u64 {
        self.state.read().await.cache_generation
    }

    /// Return `true` if the `content-publish` advisory lock is currently held and unexpired.
    pub async fn is_locked(&self) -> bool {
        let st = self.state.read().await;
        st.locks
            .get(LOCK_NAME)
            .is_some_and(|entry| entry.expires_at > Utc::now())
    }
}

#[async_trait]
impl PublishStore for InMemoryPublishStore {
    fn config(&self) -> &PublishConfig {
        &self.config
    }

    async fn begin_session(
        &self,
        input: BeginSessionInput,
    ) -> Result<BeginSessionOutput, PublishDbError> {
        let mut st = self.state.write().await;
        let now = Utc::now();

        if let Some(existing_lock) = st.locks.get(LOCK_NAME)
            && existing_lock.expires_at > now
        {
            return Err(PublishDbError::LockConflict(format!(
                "Another publish in progress (held by session {})",
                existing_lock.locked_by
            )));
        }

        let session_id = Uuid::new_v4().to_string();
        let ttl_secs = self.config.lock_ttl_secs.max(1);
        let expires_at = now + Duration::seconds(ttl_secs);
        let version = st.next_version();

        st.locks.insert(
            LOCK_NAME.to_owned(),
            LockEntry {
                locked_by: session_id.clone(),
                expires_at,
            },
        );

        let trigger = if input.trigger.is_empty() {
            "unknown".to_owned()
        } else {
            input.trigger.chars().take(500).collect()
        };

        st.session_to_version.insert(session_id.clone(), version);
        st.manifests.insert(
            version,
            ManifestRow {
                version,
                status: ManifestStatus::Publishing,
                trigger,
                file_count: 0,
                total_size_bytes: 0,
                publish_duration_ms: 0,
                pipeline_token: None,
                concept_phase_token: None,
            },
        );

        Ok(BeginSessionOutput {
            session_id,
            version,
            expected_slug_count: input.expected_slug_count,
            expires_at: expires_at.to_rfc3339(),
        })
    }

    async fn append_batch(
        &self,
        input: AppendBatchInput,
    ) -> Result<AppendBatchOutput, PublishDbError> {
        // Validate active PUBLISHING session and capture its version before doing CPU work.
        let version = {
            let st = self.state.read().await;
            let Some(&ver) = st.session_to_version.get(&input.session_id) else {
                return Err(PublishDbError::SessionNotFound(format!(
                    "No PUBLISHING session for sessionId {}",
                    input.session_id
                )));
            };
            let Some(manifest) = st.manifests.get(&ver) else {
                return Err(PublishDbError::SessionNotFound(format!(
                    "No manifest for sessionId {}",
                    input.session_id
                )));
            };
            if manifest.status != ManifestStatus::Publishing {
                return Err(PublishDbError::SessionNotFound(format!(
                    "No PUBLISHING session for sessionId {} (status={:?})",
                    input.session_id, manifest.status
                )));
            }
            ver
        };

        // Public-namespace `-Contribution` guard (dormant on QA namespace).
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

        // Sweep metadata/body_texts/branch_specs for any blocked slugs too.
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

        // Decompress HTML + optional source markdown and compute uncompressed hashes.
        let mut prepared_blobs: Vec<StoredMemoryBlob> = Vec::with_capacity(input.files.len());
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

            let (gzipped_source, source_hash) = match file.gzipped_source {
                Some(src_gz) => {
                    let src_raw = gunzip_bytes(&src_gz)?;
                    let src_hash = sha256_hex(&src_raw);
                    (Some(src_gz), Some(src_hash))
                }
                None => (None, None),
            };

            let size_bytes = decompressed.len();
            let compressed_bytes = file.gzipped_html.len();
            total_size_bytes += size_bytes as u64;
            written_slugs.push(file.slug.clone());

            prepared_blobs.push(StoredMemoryBlob {
                slug: file.slug,
                version,
                gzipped_html: file.gzipped_html,
                content_hash,
                body_hash: file.body_hash,
                size_bytes,
                compressed_bytes,
                mime_type: "text/html".to_owned(),
                gzipped_source,
                source_hash,
                source_commit: file.source_commit,
                source_repo: file.source_repo,
                action: None,
            });
        }

        let batch_digest = batch_hasher.finalize();
        let mut batch_hash = String::with_capacity(64);
        for b in batch_digest {
            use std::fmt::Write as _;
            let _ = write!(&mut batch_hash, "{b:02x}");
        }

        // Persist blobs + metadata + body_texts + branch_specs atomically under write lock.
        let mut st = self.state.write().await;
        // Re-verify session is still PUBLISHING after acquiring write lock.
        match st.manifests.get(&version) {
            Some(m) if m.status == ManifestStatus::Publishing => {}
            _ => {
                return Err(PublishDbError::SessionNotFound(format!(
                    "No PUBLISHING session for sessionId {}",
                    input.session_id
                )));
            }
        }

        for blob in prepared_blobs {
            st.content_files.insert((version, blob.slug.clone()), blob);
        }

        for meta in input.metadata {
            if blocked_set.contains(&meta.slug) {
                continue;
            }
            st.tutorials.insert(meta.slug.to_lowercase(), meta);
        }

        for (slug, text) in input.body_texts {
            if blocked_set.contains(&slug) {
                continue;
            }
            st.body_texts.insert(slug, text);
        }

        for (slug, spec) in input.branch_specs {
            if blocked_set.contains(&slug) {
                continue;
            }
            st.branch_specs.insert(slug, spec);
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
        let st = self.state.read().await;
        let Some((ver, blob)) = st.resolve_active_shell_blob(self.config.delta_read) else {
            return Ok(None);
        };
        let raw_bytes = gunzip_bytes(&blob.gzipped_html)?;
        let html = String::from_utf8(raw_bytes).map_err(|err| {
            PublishDbError::ShellUnavailable(format!("__shell__ is not valid UTF-8: {err}"))
        })?;
        let parsed =
            parse_shell(&html).map_err(|err| PublishDbError::ShellUnavailable(err.to_string()))?;
        Ok(Some((ver, parsed)))
    }

    async fn load_session_shell(
        &self,
        session_id: &str,
    ) -> Result<Option<(i32, ParsedShell)>, PublishDbError> {
        let st = self.state.read().await;
        let Some(&ver) = st.session_to_version.get(session_id) else {
            return Ok(None);
        };
        let Some(blob) = st.content_files.get(&(ver, SHELL_SLUG.to_owned())) else {
            return Ok(None);
        };
        let raw_bytes = gunzip_bytes(&blob.gzipped_html)?;
        let html = String::from_utf8(raw_bytes).map_err(|err| {
            PublishDbError::ShellUnavailable(format!("__shell__ is not valid UTF-8: {err}"))
        })?;
        let parsed =
            parse_shell(&html).map_err(|err| PublishDbError::ShellUnavailable(err.to_string()))?;
        Ok(Some((ver, parsed)))
    }

    async fn load_prior_hashes(
        &self,
        prefix: &str,
    ) -> Result<HashMap<String, PriorHashEntry>, PublishDbError> {
        let st = self.state.read().await;
        let mut map = HashMap::new();

        if self.config.delta_read && !st.content_current.is_empty() {
            for (slug, blob) in &st.content_current {
                if slug.starts_with(prefix) {
                    map.insert(
                        slug.clone(),
                        PriorHashEntry {
                            content_hash: blob.content_hash.clone(),
                            body_hash: blob.body_hash.clone(),
                        },
                    );
                }
            }
            return Ok(map);
        }

        let Some(active) = st.active_manifest() else {
            return Ok(map);
        };
        for ((ver, slug), blob) in &st.content_files {
            if *ver == active.version && slug.starts_with(prefix) {
                map.insert(
                    slug.clone(),
                    PriorHashEntry {
                        content_hash: blob.content_hash.clone(),
                        body_hash: blob.body_hash.clone(),
                    },
                );
            }
        }
        Ok(map)
    }

    async fn load_prior_manifest_tokens(&self) -> Result<PriorManifestTokens, PublishDbError> {
        let st = self.state.read().await;
        let Some(active) = st.active_manifest() else {
            return Ok(PriorManifestTokens::default());
        };
        let prior_shell_hash = match st.resolve_active_shell_blob(self.config.delta_read) {
            Some((_, blob)) => {
                let raw = gunzip_bytes(&blob.gzipped_html)?;
                let html = String::from_utf8(raw).map_err(|err| {
                    PublishDbError::ShellUnavailable(format!("__shell__ invalid UTF-8: {err}"))
                })?;
                let parsed = parse_shell(&html)
                    .map_err(|err| PublishDbError::ShellUnavailable(err.to_string()))?;
                Some(shell_hash(&parsed))
            }
            None => None,
        };
        Ok(PriorManifestTokens {
            active_version: Some(active.version),
            pipeline_token: active.pipeline_token.clone(),
            concept_phase_token: active.concept_phase_token.clone(),
            prior_shell_hash,
        })
    }

    async fn compute_concept_input_digest(&self) -> Result<String, PublishDbError> {
        let st = self.state.read().await;
        if let Some(ref digest) = st.concept_digest_override {
            return Ok(digest.clone());
        }
        // Derive deterministic probe results from in-memory concepts when no override is set.
        let concept_count = st.concepts.len() as i64;
        let probes: Vec<(String, String, i64)> = CONCEPT_DIGEST_PROBES
            .iter()
            .map(|p| {
                let n = if p.logical_name == "Concepts" {
                    concept_count
                } else {
                    0
                };
                (p.logical_name.to_owned(), String::new(), n)
            })
            .collect();
        Ok(compute_digest_from_probe_results(&probes))
    }

    async fn load_published_concepts(&self) -> Result<Vec<ConceptInput>, PublishDbError> {
        Ok(self.state.read().await.concepts.clone())
    }

    async fn load_live_topics(&self) -> Result<Vec<TopicDetailInput>, PublishDbError> {
        Ok(self.state.read().await.topics.clone())
    }

    async fn load_published_channels(&self) -> Result<Vec<ChannelDetailInput>, PublishDbError> {
        Ok(self.state.read().await.channels.clone())
    }

    async fn commit_session(
        &self,
        input: CommitSessionInput,
    ) -> Result<CommitSessionOutput, PublishDbError> {
        let started = Instant::now();
        let mut st = self.state.write().await;

        let Some(&new_version) = st.session_to_version.get(&input.session_id) else {
            return Err(PublishDbError::SessionNotFound(format!(
                "No manifest for sessionId {}",
                input.session_id
            )));
        };
        let Some(existing) = st.manifests.get(&new_version).cloned() else {
            return Err(PublishDbError::SessionNotFound(format!(
                "No manifest for sessionId {}",
                input.session_id
            )));
        };

        if existing.status == ManifestStatus::Active {
            return Ok(CommitSessionOutput {
                version: existing.version,
                file_count: existing.file_count,
                total_size_bytes: existing.total_size_bytes,
                duration_ms: existing.publish_duration_ms,
                carried_forward: 0,
                fresh_slugs: Vec::new(),
                rejected_reverts: Vec::new(),
                allowed_reverts: Vec::new(),
                already_active: true,
            });
        }

        if existing.status != ManifestStatus::Publishing {
            return Err(PublishDbError::InvalidSessionState(format!(
                "Cannot commit session in status {:?}",
                existing.status
            )));
        }

        // Capture slugs freshly written in this version BEFORE carry-forward.
        let mut fresh_slugs: Vec<String> = st
            .content_files
            .keys()
            .filter(|(v, _)| *v == new_version)
            .map(|(_, slug)| slug.clone())
            .collect();
        fresh_slugs.sort();

        // #672 revert detection across all prior versions (< new_version).
        let incoming_hashes: HashMap<String, String> = fresh_slugs
            .iter()
            .filter_map(|slug| {
                st.content_files
                    .get(&(new_version, slug.clone()))
                    .and_then(|b| b.source_hash.as_ref().map(|h| (slug.clone(), h.clone())))
            })
            .collect();

        let mut prior_by_slug: HashMap<String, Vec<(i32, String)>> = HashMap::new();
        if !incoming_hashes.is_empty() {
            for ((v, slug), blob) in &st.content_files {
                if *v < new_version
                    && incoming_hashes.contains_key(slug)
                    && let Some(ref src_hash) = blob.source_hash
                {
                    prior_by_slug
                        .entry(slug.clone())
                        .or_default()
                        .push((*v, src_hash.clone()));
                }
            }
        }
        let prior_history: HashMap<String, Vec<String>> = prior_by_slug
            .into_iter()
            .map(|(slug, mut entries)| {
                entries.sort_by_key(|a| std::cmp::Reverse(a.0)); // newest-first
                (slug, entries.into_iter().map(|(_, h)| h).collect())
            })
            .collect();

        let detected = detect_reverts_from_history(&incoming_hashes, &prior_history);
        let allow_set: HashSet<&str> = input
            .allow_revert_slugs
            .iter()
            .map(String::as_str)
            .collect();

        let mut allowed_reverts: Vec<String> = Vec::new();
        let mut rejected_reverts: Vec<RevertRecord> = Vec::new();
        let mut rejected_slugs: HashSet<String> = HashSet::new();

        for rec in detected {
            if allow_set.contains(rec.slug.as_str()) {
                allowed_reverts.push(rec.slug);
            } else {
                rejected_slugs.insert(rec.slug.clone());
                rejected_reverts.push(rec);
            }
        }

        if !rejected_slugs.is_empty() {
            for slug in &rejected_slugs {
                st.content_files.remove(&(new_version, slug.clone()));
            }
            fresh_slugs.retain(|s| !rejected_slugs.contains(s));
        }

        // Carry-forward unchanged slugs from previously-ACTIVE version unless skipped.
        let prev_active_version = st.active_manifest().map(|m| m.version);
        let mut carried_forward: usize = 0;
        if !self.config.delta_skip_carry_forward
            && let Some(prev_ver) = prev_active_version
        {
            let fresh_set: HashSet<String> = fresh_slugs.iter().cloned().collect();
            let to_carry: Vec<StoredMemoryBlob> = st
                .content_files
                .iter()
                .filter(|((v, slug), _)| *v == prev_ver && !fresh_set.contains(slug))
                .map(|(_, blob)| {
                    let mut cloned = blob.clone();
                    cloned.version = new_version;
                    cloned
                })
                .collect();
            carried_forward = to_carry.len();
            for blob in to_carry {
                st.content_files
                    .insert((new_version, blob.slug.clone()), blob);
            }
        }

        // Option B dual-write: mirror freshly written slugs into ContentCurrent + ContentHistory
        // (preserving body_hash!).
        if self.config.delta_write {
            for slug in &fresh_slugs {
                if let Some(blob) = st.content_files.get(&(new_version, slug.clone())).cloned() {
                    let mut cur_blob = blob.clone();
                    cur_blob.action = None;
                    st.content_current.insert(slug.clone(), cur_blob);

                    let mut hist_blob = blob;
                    hist_blob.action = Some("WRITTEN".to_owned());
                    st.content_history
                        .insert((new_version, slug.clone()), hist_blob);
                }
            }
        }

        // Compute aggregate counts for new_version.
        let mut file_count: usize = 0;
        let mut total_size_bytes: u64 = 0;
        for ((v, _), blob) in &st.content_files {
            if *v == new_version {
                file_count += 1;
                total_size_bytes += blob.size_bytes as u64;
            }
        }

        // Atomic manifest flip: previous ACTIVE -> SUPERSEDED, new -> ACTIVE.
        for m in st.manifests.values_mut() {
            if m.status == ManifestStatus::Active && m.version != new_version {
                m.status = ManifestStatus::Superseded;
            }
        }

        let duration_ms = started.elapsed().as_millis() as u64;
        if let Some(m) = st.manifests.get_mut(&new_version) {
            m.status = ManifestStatus::Active;
            m.file_count = file_count;
            m.total_size_bytes = total_size_bytes;
            m.publish_duration_ms = duration_ms;
            m.pipeline_token = input.pipeline_token;
            m.concept_phase_token = input.concept_phase_token;
        }

        // Release advisory lock owned by this session.
        if st
            .locks
            .get(LOCK_NAME)
            .is_some_and(|l| l.locked_by == input.session_id)
        {
            st.locks.remove(LOCK_NAME);
        }

        // Bump shared cache generation token.
        st.cache_generation += 1;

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
        let mut st = self.state.write().await;
        let Some(&version) = st.session_to_version.get(session_id) else {
            return Ok(());
        };
        let is_publishing = st
            .manifests
            .get(&version)
            .is_some_and(|m| m.status == ManifestStatus::Publishing);

        if is_publishing {
            if let Some(m) = st.manifests.get_mut(&version) {
                m.status = ManifestStatus::Failed;
                let suffix = format!(" [aborted: {}]", reason.unwrap_or("unknown"));
                m.trigger = format!("{}{suffix}", m.trigger).chars().take(500).collect();
            }
            if st
                .locks
                .get(LOCK_NAME)
                .is_some_and(|l| l.locked_by == session_id)
            {
                st.locks.remove(LOCK_NAME);
            }
        }
        Ok(())
    }

    async fn record_publish_monitor_run(
        &self,
        input: PublishMonitorRunInput,
    ) -> Result<String, PublishDbError> {
        let mut st = self.state.write().await;
        if let Some(existing) = st
            .publish_monitor_runs
            .iter_mut()
            .find(|r| r.github_run_id == input.github_run_id)
        {
            *existing = input;
        } else {
            st.publish_monitor_runs.push(input);
        }
        Ok(Uuid::new_v4().to_string())
    }

    async fn load_repo_catalog_entries(
        &self,
        slugs: &[String],
    ) -> Result<HashMap<String, RepoCatalogEntry>, PublishDbError> {
        let st = self.state.read().await;
        let mut out = HashMap::new();
        for slug in slugs {
            let key = slug.trim().to_ascii_lowercase();
            if let Some(entry) = st.repo_catalog.get(&key) {
                out.insert(key, entry.clone());
            }
        }
        Ok(out)
    }

    async fn health_check(&self) -> Result<(), PublishDbError> {
        let _ = self.state.read().await;
        Ok(())
    }
}

impl InMemoryPublishStore {
    /// Return all recorded `ContentPublishRuns` entries (for unit/integration tests).
    pub async fn publish_monitor_runs(&self) -> Vec<PublishMonitorRunInput> {
        self.state.read().await.publish_monitor_runs.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FileEntry;

    fn gzip(text: &str) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(text.as_bytes()).unwrap();
        enc.finish().unwrap()
    }

    #[tokio::test]
    async fn full_lifecycle_lock_contribution_guard_carry_forward_dual_write_and_idempotency() {
        let cfg = PublishConfig {
            delta_write: true,
            delta_read: true,
            ..PublishConfig::default()
        };
        let store = InMemoryPublishStore::new(cfg);

        // 1. Begin session 1 & verify concurrent lock conflict (409).
        let s1 = store
            .begin_session(BeginSessionInput {
                trigger: "full".into(),
                hugo_version: Some("0.145.0".into()),
                expected_slug_count: 2,
                initiator: "ci/1".into(),
            })
            .await
            .unwrap();
        assert_eq!(s1.version, 1);
        assert!(store.is_locked().await);

        let conflict = store
            .begin_session(BeginSessionInput {
                trigger: "overlap".into(),
                hugo_version: None,
                expected_slug_count: 1,
                initiator: "ci/2".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(conflict, PublishDbError::LockConflict(_)));
        assert_eq!(conflict.http_status_code(), 409);

        // 2. Append files including one `-Contribution` repo slug (blocked on public namespace!).
        let a1 = store
            .append_batch(AppendBatchInput {
                session_id: s1.session_id.clone(),
                files: vec![
                    FileEntry {
                        slug: "cap-intro".into(),
                        gzipped_html: gzip("<main>CAP Intro v1</main>"),
                        gzipped_source: Some(gzip("# CAP Intro v1")),
                        source_commit: Some("abc123".into()),
                        source_repo: Some("sap-tutorials/Tutorials".into()),
                        body_hash: Some("bh-cap-1".into()),
                    },
                    FileEntry {
                        slug: "concept-abap".into(),
                        gzipped_html: gzip("<main>ABAP Concept</main>"),
                        gzipped_source: None,
                        source_commit: None,
                        source_repo: None,
                        body_hash: Some("bh-abap-1".into()),
                    },
                    FileEntry {
                        slug: "secret-qa-draft".into(),
                        gzipped_html: gzip("<main>QA Draft</main>"),
                        gzipped_source: Some(gzip("# QA Draft")),
                        source_commit: None,
                        source_repo: Some("sap-tutorials/btp-Contribution".into()),
                        body_hash: None,
                    },
                ],
                metadata: vec![
                    TutorialMetadataInput {
                        slug: "cap-intro".into(),
                        title: "CAP Intro".into(),
                        ..Default::default()
                    },
                    TutorialMetadataInput {
                        slug: "secret-qa-draft".into(),
                        title: "QA Draft".into(),
                        ..Default::default()
                    },
                ],
                body_texts: HashMap::from([
                    ("cap-intro".into(), "plain body".into()),
                    ("secret-qa-draft".into(), "blocked body".into()),
                ]),
                branch_specs: HashMap::from([(
                    "secret-qa-draft".into(),
                    serde_json::json!({"branchPoints": []}),
                )]),
                is_server_render: false,
            })
            .await
            .unwrap();
        assert_eq!(a1.slugs_accepted, 2);
        assert_eq!(a1.written_slugs, vec!["cap-intro", "concept-abap"]);
        assert_eq!(a1.blocked_contribution_slugs, vec!["secret-qa-draft"]);
        assert!(
            store
                .get_tutorial_metadata("secret-qa-draft")
                .await
                .is_none()
        );
        assert!(store.get_body_text("secret-qa-draft").await.is_none());
        assert!(store.get_branch_spec("secret-qa-draft").await.is_none());
        assert!(store.get_tutorial_metadata("cap-intro").await.is_some());

        // 3. Commit v1 -> Option B dual-write preserves bodyHash + lock released + generation bumped.
        let c1 = store
            .commit_session(CommitSessionInput {
                session_id: s1.session_id.clone(),
                allow_revert_slugs: vec![],
                pipeline_token: Some("pipe-1".into()),
                concept_phase_token: Some("cpt-1".into()),
            })
            .await
            .unwrap();
        assert_eq!(c1.version, 1);
        assert_eq!(c1.file_count, 2);
        assert_eq!(c1.carried_forward, 0);
        assert!(!c1.already_active);
        assert!(!store.is_locked().await);
        assert_eq!(store.cache_generation().await, 1);

        let cur_concept = store.get_current_blob("concept-abap").await.unwrap();
        assert_eq!(cur_concept.body_hash.as_deref(), Some("bh-abap-1"));
        let hist_v1 = store.get_history_blobs(1).await;
        assert_eq!(hist_v1.len(), 2);
        assert_eq!(
            hist_v1
                .iter()
                .find(|b| b.slug == "concept-abap")
                .unwrap()
                .body_hash
                .as_deref(),
            Some("bh-abap-1")
        );

        // 4. Idempotent re-commit returns already_active = true without touching state.
        let c1_again = store
            .commit_session(CommitSessionInput {
                session_id: s1.session_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(c1_again.already_active);
        assert_eq!(c1_again.version, 1);
        assert_eq!(c1_again.file_count, 2);
        assert!(c1_again.fresh_slugs.is_empty());

        // 5. Delta publish v2: only update `cap-intro`; `concept-abap` must carry forward with bodyHash!
        let s2 = store
            .begin_session(BeginSessionInput {
                trigger: "delta".into(),
                hugo_version: None,
                expected_slug_count: 1,
                initiator: "ci/2".into(),
            })
            .await
            .unwrap();
        assert_eq!(s2.version, 2);

        store
            .append_batch(AppendBatchInput {
                session_id: s2.session_id.clone(),
                files: vec![FileEntry {
                    slug: "cap-intro".into(),
                    gzipped_html: gzip("<main>CAP Intro v2</main>"),
                    gzipped_source: Some(gzip("# CAP Intro v2")),
                    source_commit: Some("def456".into()),
                    source_repo: Some("sap-tutorials/Tutorials".into()),
                    body_hash: Some("bh-cap-2".into()),
                }],
                ..Default::default()
            })
            .await
            .unwrap();

        let c2 = store
            .commit_session(CommitSessionInput {
                session_id: s2.session_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(c2.version, 2);
        assert_eq!(c2.file_count, 2);
        assert_eq!(c2.carried_forward, 1);
        assert_eq!(c2.fresh_slugs, vec!["cap-intro"]);

        let carried = store.get_active_blob("concept-abap").await.unwrap();
        assert_eq!(carried.version, 2);
        assert_eq!(carried.body_hash.as_deref(), Some("bh-abap-1"));

        // load_prior_hashes with prefix "concept-" returns concept-abap with bodyHash.
        let prior = store.load_prior_hashes("concept-").await.unwrap();
        assert_eq!(prior.len(), 1);
        assert_eq!(
            prior["concept-abap"].body_hash.as_deref(),
            Some("bh-abap-1")
        );
    }

    #[tokio::test]
    async fn qa_namespace_allows_contribution_repos() {
        let qa_cfg = PublishConfig {
            namespace: "com.sap.developers.ims.qa".into(),
            ..PublishConfig::default()
        };
        assert!(!qa_cfg.is_public_namespace());
        let store = InMemoryPublishStore::new(qa_cfg);

        let s = store
            .begin_session(BeginSessionInput {
                trigger: "qa".into(),
                hugo_version: None,
                expected_slug_count: 1,
                initiator: "ci/qa".into(),
            })
            .await
            .unwrap();

        let out = store
            .append_batch(AppendBatchInput {
                session_id: s.session_id.clone(),
                files: vec![FileEntry {
                    slug: "draft-tutorial".into(),
                    gzipped_html: gzip("<main>QA OK</main>"),
                    gzipped_source: Some(gzip("# QA OK")),
                    source_commit: None,
                    source_repo: Some("sap-tutorials/btp-Contribution".into()),
                    body_hash: None,
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(out.slugs_accepted, 1);
        assert!(out.blocked_contribution_slugs.is_empty());
    }

    #[tokio::test]
    async fn revert_guard_rejects_abandoned_source_hash_unless_explicitly_allowed() {
        let store = InMemoryPublishStore::default();

        // Publish v1 (source A)
        let s1 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s1.session_id.clone(),
                files: vec![FileEntry {
                    slug: "my-tut".into(),
                    gzipped_html: gzip("<main>v1</main>"),
                    gzipped_source: Some(gzip("SOURCE_A")),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .commit_session(CommitSessionInput {
                session_id: s1.session_id,
                ..Default::default()
            })
            .await
            .unwrap();

        // Publish v2 (source B)
        let s2 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s2.session_id.clone(),
                files: vec![FileEntry {
                    slug: "my-tut".into(),
                    gzipped_html: gzip("<main>v2</main>"),
                    gzipped_source: Some(gzip("SOURCE_B")),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .commit_session(CommitSessionInput {
                session_id: s2.session_id,
                ..Default::default()
            })
            .await
            .unwrap();

        // Attempt v3 with source A -> rejected, v2 carried forward!
        let s3 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s3.session_id.clone(),
                files: vec![FileEntry {
                    slug: "my-tut".into(),
                    gzipped_html: gzip("<main>v1-reverted</main>"),
                    gzipped_source: Some(gzip("SOURCE_A")),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        let c3 = store
            .commit_session(CommitSessionInput {
                session_id: s3.session_id,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(c3.rejected_reverts.len(), 1);
        assert_eq!(c3.rejected_reverts[0].slug, "my-tut");
        assert_eq!(
            c3.rejected_reverts[0].previous_source_hash,
            sha256_hex(b"SOURCE_B")
        );
        assert_eq!(
            c3.rejected_reverts[0].new_source_hash,
            sha256_hex(b"SOURCE_A")
        );
        assert!(c3.fresh_slugs.is_empty());
        assert_eq!(c3.carried_forward, 1);
        assert_eq!(
            store
                .get_active_blob("my-tut")
                .await
                .unwrap()
                .source_hash
                .as_deref(),
            Some(sha256_hex(b"SOURCE_B").as_str())
        );

        // Attempt v4 with source A + allow_revert_slugs: ["my-tut"] -> permitted!
        let s4 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s4.session_id.clone(),
                files: vec![FileEntry {
                    slug: "my-tut".into(),
                    gzipped_html: gzip("<main>v1-approved</main>"),
                    gzipped_source: Some(gzip("SOURCE_A")),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        let c4 = store
            .commit_session(CommitSessionInput {
                session_id: s4.session_id,
                allow_revert_slugs: vec!["my-tut".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(c4.rejected_reverts.is_empty());
        assert_eq!(c4.allowed_reverts, vec!["my-tut"]);
        assert_eq!(c4.fresh_slugs, vec!["my-tut"]);
        assert_eq!(
            store
                .get_active_blob("my-tut")
                .await
                .unwrap()
                .source_hash
                .as_deref(),
            Some(sha256_hex(b"SOURCE_A").as_str())
        );
    }

    #[tokio::test]
    async fn abort_releases_lock_and_prevents_commit() {
        let store = InMemoryPublishStore::default();
        let s1 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        assert!(store.is_locked().await);

        store
            .abort_session(&s1.session_id, Some("client timeout"))
            .await
            .unwrap();
        assert!(!store.is_locked().await);

        // Idempotent second abort succeeds.
        store.abort_session(&s1.session_id, None).await.unwrap();

        // Committing an aborted session returns InvalidSessionState (409).
        let err = store
            .commit_session(CommitSessionInput {
                session_id: s1.session_id,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PublishDbError::InvalidSessionState(_)));
        assert_eq!(err.http_status_code(), 409);

        // A new session can immediately acquire the lock.
        let s2 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        assert_eq!(s2.version, 2);
    }

    #[tokio::test]
    async fn seed_shell_and_manifest_tokens_work() {
        let store = InMemoryPublishStore::default();
        store.seed_shell(7, "<html><!-- MAIN --></html>").await;

        let (ver, shell) = store.load_active_shell().await.unwrap().unwrap();
        assert_eq!(ver, 7);
        assert_eq!(shell.before, "<html>");
        assert_eq!(shell.after, "</html>");

        let tokens = store.load_prior_manifest_tokens().await.unwrap();
        assert_eq!(tokens.active_version, Some(7));
        assert_eq!(tokens.prior_shell_hash, Some(shell_hash(&shell)));
    }

    #[tokio::test]
    async fn expired_lock_can_be_claimed_by_next_session() {
        let store = InMemoryPublishStore::default();
        let s1 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        assert!(store.is_locked().await);

        store.expire_lock().await;
        assert!(!store.is_locked().await);

        let s2 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        assert_eq!(s2.version, 2);
        assert_ne!(s1.session_id, s2.session_id);
        assert!(store.is_locked().await);
    }

    #[tokio::test]
    async fn delta_skip_carry_forward_omits_unchanged_rows_from_new_version() {
        let cfg = PublishConfig {
            delta_write: true,
            delta_read: true,
            delta_skip_carry_forward: true,
            ..PublishConfig::default()
        };
        let store = InMemoryPublishStore::new(cfg);

        // v1 writes a + b
        let s1 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s1.session_id.clone(),
                files: vec![
                    FileEntry {
                        slug: "slug-a".into(),
                        gzipped_html: gzip("<main>A1</main>"),
                        ..Default::default()
                    },
                    FileEntry {
                        slug: "slug-b".into(),
                        gzipped_html: gzip("<main>B1</main>"),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .commit_session(CommitSessionInput {
                session_id: s1.session_id,
                ..Default::default()
            })
            .await
            .unwrap();

        // v2 writes only slug-a; carry-forward is skipped!
        let s2 = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s2.session_id.clone(),
                files: vec![FileEntry {
                    slug: "slug-a".into(),
                    gzipped_html: gzip("<main>A2</main>"),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        let c2 = store
            .commit_session(CommitSessionInput {
                session_id: s2.session_id,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(c2.carried_forward, 0);
        assert_eq!(c2.file_count, 1);
        assert!(store.get_active_blob("slug-b").await.is_none());
        // ContentCurrent still retains slug-b from v1!
        assert!(store.get_current_blob("slug-b").await.is_some());
    }

    #[tokio::test]
    async fn bad_gzip_and_unknown_session_return_expected_http_codes() {
        let store = InMemoryPublishStore::default();

        let err = store
            .append_batch(AppendBatchInput {
                session_id: "nonexistent".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PublishDbError::SessionNotFound(_)));
        assert_eq!(err.http_status_code(), 404);

        let err = store
            .commit_session(CommitSessionInput {
                session_id: "nonexistent".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PublishDbError::SessionNotFound(_)));
        assert_eq!(err.http_status_code(), 404);

        let s = store
            .begin_session(BeginSessionInput::default())
            .await
            .unwrap();
        let err = store
            .append_batch(AppendBatchInput {
                session_id: s.session_id.clone(),
                files: vec![FileEntry {
                    slug: "corrupt".into(),
                    gzipped_html: b"not valid gzip bytes".to_vec(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PublishDbError::BadInput(_)));
        assert_eq!(err.http_status_code(), 400);

        // Idempotent re-append overwrites same slug cleanly in the open session.
        store
            .append_batch(AppendBatchInput {
                session_id: s.session_id.clone(),
                files: vec![FileEntry {
                    slug: "retry-slug".into(),
                    gzipped_html: gzip("<main>try1</main>"),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .append_batch(AppendBatchInput {
                session_id: s.session_id.clone(),
                files: vec![FileEntry {
                    slug: "retry-slug".into(),
                    gzipped_html: gzip("<main>try2</main>"),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        let c = store
            .commit_session(CommitSessionInput {
                session_id: s.session_id,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(c.file_count, 1);
        assert_eq!(
            store
                .get_active_blob("retry-slug")
                .await
                .unwrap()
                .content_hash,
            sha256_hex(b"<main>try2</main>")
        );
    }

    #[tokio::test]
    async fn seeded_catalog_and_digest_roundtrip() {
        let store = InMemoryPublishStore::default();
        store
            .seed_concepts(vec![ConceptInput {
                slug: "sap-cap".into(),
                name: "SAP CAP".into(),
                ..Default::default()
            }])
            .await;
        store
            .seed_topics(vec![TopicDetailInput {
                slug: "cap".into(),
                label: "CAP".into(),
                ..Default::default()
            }])
            .await;
        store
            .seed_channels(vec![ChannelDetailInput {
                slug: "sap-devs".into(),
                name: "SAP Developers".into(),
                ..Default::default()
            }])
            .await;

        assert_eq!(store.load_published_concepts().await.unwrap().len(), 1);
        assert_eq!(store.load_live_topics().await.unwrap().len(), 1);
        assert_eq!(store.load_published_channels().await.unwrap().len(), 1);

        let d_default = store.compute_concept_input_digest().await.unwrap();
        assert_eq!(d_default.len(), 64);

        store.seed_concept_digest("custom-digest-hex").await;
        assert_eq!(
            store.compute_concept_input_digest().await.unwrap(),
            "custom-digest-hex"
        );
        store.health_check().await.unwrap();
    }
}
