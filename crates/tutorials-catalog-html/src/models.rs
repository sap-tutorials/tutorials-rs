//! Data models and error types for SAP Developers catalog HTML rendering.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by catalog HTML renderers and parallel batch engines.
#[derive(Debug, Error)]
pub enum CatalogRenderError {
    /// Required entity identifier or display label was empty.
    #[error("{context}: {field} is required")]
    MissingField {
        context: &'static str,
        field: &'static str,
    },

    /// Gzip compression failed for a rendered document.
    #[error("gzip compression failed for {key}: {source}")]
    Compression {
        key: String,
        #[source]
        source: std::io::Error,
    },

    /// More than [`crate::MAX_ERROR_RATE`] (5%) of items in a batch failed to render.
    #[error("error rate too high ({errored}/{seen}) — aborting phase")]
    ErrorRateExceeded { errored: usize, seen: usize },
}

/// Tutorial card reference inside a concept's `teaches` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConceptTutorialRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub experience_tag: Option<String>,
    #[serde(default)]
    pub step_count: Option<i32>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Concept-to-concept relationship reference (`requires`, `requiredBy`, `relatedTo`).
///
/// Callers map DB `name` -> `title` before rendering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConceptRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// External SAP Learning Journey reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LearningJourneyRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub duration_hours: Option<String>,
}

/// External SAP Help documentation reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelpDocRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub source_label: Option<String>,
}

/// External SAP Community blog post reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlogPostRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub author_name: Option<String>,
}

/// External SAP Discovery Center mission reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryMissionRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub effort_level: Option<String>,
    #[serde(default)]
    pub category_label: Option<String>,
}

/// External video reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub channel_title: Option<String>,
}

/// External official API documentation reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiDocRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub api_type: Option<String>,
}

/// External code sample reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SampleRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
}

/// External upcoming hands-on community event reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityEventRef {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
}

/// Full input payload for rendering a `/concepts/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConceptInput {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub teaches: Vec<ConceptTutorialRef>,
    #[serde(default)]
    pub requires: Vec<ConceptRef>,
    #[serde(default)]
    pub required_by: Vec<ConceptRef>,
    #[serde(default)]
    pub related_to: Vec<ConceptRef>,
    #[serde(default)]
    pub learning_journeys: Vec<LearningJourneyRef>,
    #[serde(default)]
    pub help_docs: Vec<HelpDocRef>,
    #[serde(default)]
    pub blog_posts: Vec<BlogPostRef>,
    #[serde(default)]
    pub discovery_missions: Vec<DiscoveryMissionRef>,
    #[serde(default)]
    pub videos: Vec<VideoRef>,
    #[serde(default)]
    pub api_docs: Vec<ApiDocRef>,
    #[serde(default)]
    pub samples: Vec<SampleRef>,
    #[serde(default)]
    pub community_events: Vec<CommunityEventRef>,
}

/// Tutorial list entry inside a `/topics/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicTutorialItem {
    pub href: String,
    pub title: String,
    #[serde(default)]
    pub is_new: bool,
    #[serde(default)]
    pub level: Option<String>,
}

/// Concept list entry inside a `/topics/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicConceptItem {
    pub slug: String,
    pub name: String,
}

/// Related topic tag link inside a `/topics/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicRelatedTag {
    pub slug: String,
    pub label: String,
}

/// Related external channel entry inside a `/topics/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicRelatedChannel {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub owner_type: Option<String>,
}

/// Full input payload for rendering a `/topics/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicDetailInput {
    pub slug: String,
    pub label: String,
    #[serde(default)]
    pub facet: String,
    #[serde(default)]
    pub tutorials: Vec<TopicTutorialItem>,
    #[serde(default)]
    pub concepts: Vec<TopicConceptItem>,
    #[serde(default)]
    pub related_tags: Vec<TopicRelatedTag>,
    #[serde(default)]
    pub related_channels: Vec<TopicRelatedChannel>,
    #[serde(default)]
    pub sm_tech_ids: Vec<String>,
}

/// Topic crosswalk entry inside a `/channels/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelTopicItem {
    pub slug: String,
    pub label: String,
    #[serde(default)]
    pub tutorial_count: usize,
    #[serde(default)]
    pub relevance: i32,
}

/// Full input payload for rendering a `/channels/:slug/` detail page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelDetailInput {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub owner_type: Option<String>,
    #[serde(default)]
    pub topics: Vec<ChannelTopicItem>,
}

/// Rendered `<main>...</main>` HTML body fragment and its SHA-256 hex digest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderedBody {
    pub body: String,
    pub content_hash: String,
}
