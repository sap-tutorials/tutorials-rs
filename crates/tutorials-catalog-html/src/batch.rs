//! Parallel `rayon` batch renderer with true `bodyHash` delta skipping (#2802 Finding 1).

use crate::channel::{channel_meta_description, render_channel_detail};
use crate::concept::{concept_meta_description, render_concept_detail};
use crate::models::{
    CatalogRenderError, ChannelDetailInput, ConceptInput, RenderedBody, TopicDetailInput,
};
use crate::topic::{render_topic_detail, topic_meta_description};
use flate2::Compression;
use flate2::write::GzEncoder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write as _;
use std::time::Instant;
use tutorials_shell::{PageMeta, ParsedShell, compose_shell, compute_body_hash, sha256_hex};

/// Maximum tolerated per-batch error fraction (5%); strictly greater aborts the batch.
pub const MAX_ERROR_RATE: f64 = 0.05;

/// Prior stored hashes for a catalog key (`concept-<slug>`, `topic-<slug>`, `channel-<slug>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PriorHashEntry {
    pub content_hash: String,
    #[serde(default)]
    pub body_hash: Option<String>,
}

/// Gzipped HTML document ready for upload to HANA `ContentFiles` / `ContentCurrent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedBlob {
    pub key: String,
    pub gzipped_html: Vec<u8>,
    pub content_hash: String,
    pub body_hash: String,
    pub size_bytes: usize,
}

/// Summary and rendered blobs from a parallel catalog batch pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRenderOutcome {
    #[serde(skip)]
    pub blobs: Vec<RenderedBlob>,
    pub seen: usize,
    pub changed: usize,
    pub skipped: usize,
    pub recomposed: usize,
    pub errored: usize,
    pub duration_ms: u64,
}

enum ItemOutcome {
    Skipped,
    Changed {
        blob: RenderedBlob,
        recomposed: bool,
    },
    Errored,
}

fn gzip_bytes(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

fn render_batch_generic<T, F>(
    items: &[T],
    shell: &ParsedShell,
    prior: &HashMap<String, PriorHashEntry>,
    shell_unchanged: bool,
    kind_label: &'static str,
    render_one: F,
) -> Result<BatchRenderOutcome, CatalogRenderError>
where
    T: Sync,
    F: Fn(&T) -> Result<(String, RenderedBody, PageMeta), CatalogRenderError> + Sync,
{
    let started = Instant::now();
    let seen = items.len();

    let results: Vec<ItemOutcome> = items
        .par_iter()
        .map(|item| {
            let (key, rendered, meta) = match render_one(item) {
                Ok(v) => v,
                Err(err) => {
                    tracing::error!(kind = kind_label, error = %err, "catalog item render failed");
                    return ItemOutcome::Errored;
                }
            };

            let body_hash = compute_body_hash(&rendered.body, &meta);
            let prior_entry = prior.get(&key);
            let prior_body_matches = prior_entry
                .and_then(|p| p.body_hash.as_deref())
                .is_some_and(|bh| bh == body_hash);

            // Fast delta skip (#2802 Finding 1): if the shell is unchanged and bodyHash
            // matches, skip immediately without compose_shell, full-doc SHA-256, or gzip.
            if shell_unchanged && prior_body_matches {
                return ItemOutcome::Skipped;
            }

            let full_doc = compose_shell(shell, &rendered.body, &meta);
            let content_hash = sha256_hex(full_doc.as_bytes());

            if prior_entry.is_some_and(|p| p.content_hash == content_hash) {
                return ItemOutcome::Skipped;
            }

            let size_bytes = full_doc.len();
            let gzipped_html = match gzip_bytes(full_doc.as_bytes()) {
                Ok(gz) => gz,
                Err(err) => {
                    tracing::error!(
                        kind = kind_label,
                        key = %key,
                        error = %err,
                        "gzip compression failed"
                    );
                    return ItemOutcome::Errored;
                }
            };

            ItemOutcome::Changed {
                blob: RenderedBlob {
                    key,
                    gzipped_html,
                    content_hash,
                    body_hash,
                    size_bytes,
                },
                recomposed: prior_body_matches,
            }
        })
        .collect();

    let mut blobs = Vec::new();
    let mut skipped = 0usize;
    let mut recomposed = 0usize;
    let mut errored = 0usize;

    for outcome in results {
        match outcome {
            ItemOutcome::Skipped => skipped += 1,
            ItemOutcome::Changed {
                blob,
                recomposed: was_recomposed,
            } => {
                if was_recomposed {
                    recomposed += 1;
                }
                blobs.push(blob);
            }
            ItemOutcome::Errored => errored += 1,
        }
    }

    if seen > 0 && (errored as f64) / (seen as f64) > MAX_ERROR_RATE {
        return Err(CatalogRenderError::ErrorRateExceeded { errored, seen });
    }

    let changed = blobs.len();
    let duration_ms = started.elapsed().as_millis() as u64;

    Ok(BatchRenderOutcome {
        blobs,
        seen,
        changed,
        skipped,
        recomposed,
        errored,
        duration_ms,
    })
}

/// Render a batch of concepts in parallel with `bodyHash` delta skipping and gzip compression.
pub fn render_concepts_batch(
    concepts: &[ConceptInput],
    shell: &ParsedShell,
    prior: &HashMap<String, PriorHashEntry>,
    shell_unchanged: bool,
) -> Result<BatchRenderOutcome, CatalogRenderError> {
    render_batch_generic(
        concepts,
        shell,
        prior,
        shell_unchanged,
        "concept",
        |concept| {
            let rendered = render_concept_detail(concept)?;
            let key = format!("concept-{}", concept.slug);
            let meta = PageMeta {
                kind: "concept".to_owned(),
                slug: concept.slug.clone(),
                title: concept.name.clone(),
                description: Some(concept_meta_description(concept)),
                canonical_url: None,
                sm_tech_ids: Vec::new(),
            };
            Ok((key, rendered, meta))
        },
    )
}

/// Render a batch of topics in parallel with `bodyHash` delta skipping and gzip compression.
pub fn render_topics_batch(
    topics: &[TopicDetailInput],
    shell: &ParsedShell,
    prior: &HashMap<String, PriorHashEntry>,
    shell_unchanged: bool,
) -> Result<BatchRenderOutcome, CatalogRenderError> {
    render_batch_generic(topics, shell, prior, shell_unchanged, "topic", |topic| {
        let rendered = render_topic_detail(topic)?;
        let key = format!("topic-{}", topic.slug);
        let meta = PageMeta {
            kind: "topic".to_owned(),
            slug: topic.slug.clone(),
            title: topic.label.clone(),
            description: Some(topic_meta_description(topic)),
            canonical_url: None,
            sm_tech_ids: topic.sm_tech_ids.clone(),
        };
        Ok((key, rendered, meta))
    })
}

/// Render a batch of channels in parallel with `bodyHash` delta skipping and gzip compression.
pub fn render_channels_batch(
    channels: &[ChannelDetailInput],
    shell: &ParsedShell,
    prior: &HashMap<String, PriorHashEntry>,
    shell_unchanged: bool,
) -> Result<BatchRenderOutcome, CatalogRenderError> {
    render_batch_generic(
        channels,
        shell,
        prior,
        shell_unchanged,
        "channel",
        |channel| {
            let rendered = render_channel_detail(channel)?;
            let key = format!("channel-{}", channel.slug);
            let meta = PageMeta {
                kind: "channel".to_owned(),
                slug: channel.slug.clone(),
                title: channel.name.clone(),
                description: Some(channel_meta_description(channel)),
                canonical_url: None,
                sm_tech_ids: Vec::new(),
            };
            Ok((key, rendered, meta))
        },
    )
}
