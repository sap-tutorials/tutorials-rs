//! Topic detail HTML body renderer and meta description generator.
//!
//! Byte-for-byte port of `srv/lib/topic-detail-render.js` and
//! `topicMetaDescription` from `srv/lib/publish-topics.js`.

use crate::escape::{encode_uri_component, escape_html, owner_badge};
use crate::models::{CatalogRenderError, RenderedBody, TopicDetailInput};
use std::fmt::Write as _;
use tutorials_shell::sha256_hex;

const META_DESC_MAX: usize = 160;

/// Build the `<meta name="description">` text for a topic page.
///
/// Mirrors `publish-topics.js#topicMetaDescription`.
pub fn topic_meta_description(topic: &TopicDetailInput) -> String {
    let n = topic.tutorials.len();
    let c = topic.concepts.len();
    let n_plural = if n == 1 { "" } else { "s" };
    let c_plural = if c == 1 { "" } else { "s" };
    let raw = format!(
        "{}: {n} tutorial{n_plural} and {c} concept{c_plural} on developers.sap.com.",
        topic.label
    );
    raw.chars().take(META_DESC_MAX).collect()
}

/// Render a topic detail page `<main>` body fragment and its SHA-256 hex digest.
///
/// Output matches `srv/lib/topic-detail-render.js` byte-for-byte.
pub fn render_topic_detail(topic: &TopicDetailInput) -> Result<RenderedBody, CatalogRenderError> {
    if topic.slug.is_empty() {
        return Err(CatalogRenderError::MissingField {
            context: "render_topic_detail",
            field: "topic.slug",
        });
    }
    if topic.label.is_empty() {
        return Err(CatalogRenderError::MissingField {
            context: "render_topic_detail",
            field: "topic.label",
        });
    }

    let mut tutorials = String::new();
    for t in &topic.tutorials {
        let new_span = if t.is_new {
            r#"<span class="topic-tutorials__new">NEW</span>"#
        } else {
            ""
        };
        let level_span = match t.level.as_deref() {
            Some(lvl) if !lvl.is_empty() => {
                format!(
                    r#"<span class="topic-tutorials__level">{}</span>"#,
                    escape_html(lvl)
                )
            }
            _ => String::new(),
        };
        let _ = write!(
            tutorials,
            "\n      <li class=\"topic-tutorials__item\">\n        <a class=\"topic-tutorials__link\" href=\"{}\">{}</a>\n        {new_span}\n        {level_span}\n      </li>",
            escape_html(&t.href),
            escape_html(&t.title),
        );
    }
    let tutorials_inner = if tutorials.is_empty() {
        "<li>No tutorials yet.</li>"
    } else {
        tutorials.as_str()
    };

    let mut concepts = String::new();
    for c in &topic.concepts {
        let _ = write!(
            concepts,
            "\n      <li class=\"topic-concepts__item\"><a href=\"/concepts/{}/\">{}</a></li>",
            escape_html(&c.slug),
            escape_html(&c.name),
        );
    }
    let concepts_section = if concepts.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"topic-concepts\" aria-labelledby=\"topic-concepts-h\">\n        <h2 id=\"topic-concepts-h\">Concepts in this topic</h2>\n        <ul class=\"topic-concepts__list\" role=\"list\">{concepts}</ul>\n      </section>"
        )
    };

    let mut related = String::new();
    for r in &topic.related_tags {
        let _ = write!(
            related,
            "\n      <li class=\"topic-related__item\"><a href=\"/topics/{}/\">{}</a></li>",
            escape_html(&r.slug),
            escape_html(&r.label),
        );
    }
    let related_section = if related.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"topic-related\" aria-labelledby=\"topic-related-h\">\n        <h2 id=\"topic-related-h\">Related topics</h2>\n        <ul class=\"topic-related__list\" role=\"list\">{related}</ul>\n      </section>"
        )
    };

    let mut channel_items = String::new();
    for c in &topic.related_channels {
        let owner = c.owner_type.as_deref().unwrap_or("");
        let badge = owner_badge(c.owner_type.as_deref());
        let _ = write!(
            channel_items,
            "\n      <li class=\"topic-channels__item\">\n        <a href=\"{}\" rel=\"noopener\" target=\"_blank\">{}</a>\n        <span class=\"topic-channels__badge\" data-owner=\"{}\">{}</span>\n      </li>",
            escape_html(&c.url),
            escape_html(&c.name),
            escape_html(owner),
            escape_html(badge),
        );
    }
    let channels_section = if channel_items.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"topic-channels\" aria-labelledby=\"topic-channels-h\">\n        <h2 id=\"topic-channels-h\">Related channels</h2>\n        <ul class=\"topic-channels__list\" role=\"list\">{channel_items}</ul>\n      </section>"
        )
    };

    let label_esc = escape_html(&topic.label);
    let facet_esc = escape_html(&topic.facet);
    let cluster_esc = escape_html(&encode_uri_component(&topic.slug));

    let body = format!(
        concat!(
            "<main>\n",
            "  <article class=\"topic-detail\">\n",
            "    <nav class=\"topic-breadcrumb\" aria-label=\"Breadcrumb\">\n",
            "      <ol class=\"topic-breadcrumb__list\">\n",
            "        <li><a href=\"/\">Home</a></li>\n",
            "        <li><a href=\"/topics/\">Topics</a></li>\n",
            "        <li aria-current=\"page\">{label_esc}</li>\n",
            "      </ol>\n",
            "    </nav>\n",
            "    <header class=\"topic-detail__header\">\n",
            "      <h1 class=\"topic-detail__title\">{label_esc}</h1>\n",
            "      <p class=\"topic-detail__facet\">{facet_esc}</p>\n",
            "      <p class=\"topic-detail__graph-link\"><a href=\"/explore/?cluster={cluster_esc}\">Explore in Knowledge Graph →</a></p>\n",
            "    </header>\n",
            "    <section class=\"topic-tutorials\" aria-labelledby=\"topic-tutorials-h\">\n",
            "      <h2 id=\"topic-tutorials-h\">Tutorials</h2>\n",
            "      <ul class=\"topic-tutorials__list\" role=\"list\">{tutorials_inner}</ul>\n",
            "    </section>\n",
            "    {concepts_section}\n",
            "    {related_section}\n",
            "    {channels_section}\n",
            "  </article>\n",
            "</main>",
        ),
        label_esc = label_esc,
        facet_esc = facet_esc,
        cluster_esc = cluster_esc,
        tutorials_inner = tutorials_inner,
        concepts_section = concepts_section,
        related_section = related_section,
        channels_section = channels_section,
    );

    let content_hash = sha256_hex(body.as_bytes());
    Ok(RenderedBody { body, content_hash })
}
