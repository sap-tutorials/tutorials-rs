//! Parallel Rust HTML renderers and true `bodyHash` delta engine for SAP Developers
//! catalog pages (`/concepts/`, `/topics/`, and `/channels/`).
//!
//! Byte-for-byte port of the Node.js renderers in `tutorials-ims`.

pub mod batch;
pub mod channel;
pub mod concept;
pub mod escape;
pub mod markdown;
pub mod models;
pub mod topic;

pub use batch::{
    BatchRenderOutcome, MAX_ERROR_RATE, PriorHashEntry, RenderedBlob, render_channels_batch,
    render_concepts_batch, render_topics_batch,
};
pub use channel::{channel_meta_description, render_channel_detail};
pub use concept::{concept_meta_description, render_concept_detail, strip_markdown};
pub use escape::{encode_uri_component, escape_html};
pub use markdown::render_markdown;
pub use models::{
    ApiDocRef, BlogPostRef, CatalogRenderError, ChannelDetailInput, ChannelTopicItem,
    CommunityEventRef, ConceptInput, ConceptRef, ConceptTutorialRef, DiscoveryMissionRef,
    HelpDocRef, LearningJourneyRef, RenderedBody, SampleRef, TopicConceptItem, TopicDetailInput,
    TopicRelatedChannel, TopicRelatedTag, TopicTutorialItem, VideoRef,
};
pub use topic::{render_topic_detail, topic_meta_description};
