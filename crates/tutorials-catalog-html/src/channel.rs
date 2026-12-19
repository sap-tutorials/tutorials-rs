//! Channel detail HTML body renderer and meta description generator.
//!
//! Byte-for-byte port of `packages/channels/channel-detail-render.js` and
//! `channelMetaDescription` from `packages/channels/publish-channels.js`.

use crate::escape::{escape_html, owner_badge};
use crate::models::{CatalogRenderError, ChannelDetailInput, RenderedBody};
use std::fmt::Write as _;
use tutorials_shell::sha256_hex;

const META_DESC_MAX: usize = 160;

/// Case-insensitive `http://` / `https://` scheme guard matching `safeUrl` in
/// `channel-detail-render.js`.
fn safe_url(url: Option<&str>) -> String {
    let Some(s) = url else {
        return String::new();
    };
    let is_http = s.len() >= 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"http://");
    let is_https = s.len() >= 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"https://");
    if is_http || is_https {
        escape_html(s)
    } else {
        String::new()
    }
}

/// Build the `<meta name="description">` text for a channel page.
///
/// Mirrors `publish-channels.js#channelMetaDescription`.
pub fn channel_meta_description(channel: &ChannelDetailInput) -> String {
    let n = channel.topics.len();
    let plural = if n == 1 { "" } else { "s" };
    let raw = format!(
        "{}: {n} topic{plural} covered on developers.sap.com.",
        channel.name
    );
    raw.chars().take(META_DESC_MAX).collect()
}

/// Render a channel detail page `<main>` body fragment and its SHA-256 hex digest.
///
/// Output matches `packages/channels/channel-detail-render.js` byte-for-byte.
pub fn render_channel_detail(
    channel: &ChannelDetailInput,
) -> Result<RenderedBody, CatalogRenderError> {
    if channel.slug.is_empty() {
        return Err(CatalogRenderError::MissingField {
            context: "render_channel_detail",
            field: "channel.slug",
        });
    }
    if channel.name.is_empty() {
        return Err(CatalogRenderError::MissingField {
            context: "render_channel_detail",
            field: "channel.name",
        });
    }

    let mut topic_items = String::new();
    for t in &channel.topics {
        let plural = if t.tutorial_count == 1 { "" } else { "s" };
        let _ = write!(
            topic_items,
            "\n    <li class=\"channel-topics__item\">\n      <a href=\"/topics/{}/\">{}</a>\n      <span class=\"channel-topics__count\">{} tutorial{plural}</span>\n    </li>",
            escape_html(&t.slug),
            escape_html(&t.label),
            escape_html(&t.tutorial_count.to_string()),
        );
    }

    let topics_section = if topic_items.is_empty() {
        r#"<section class="channel-topics"><p class="channel-topics__empty">No topic crosswalk data yet.</p></section>"#.to_owned()
    } else {
        format!(
            "<section class=\"channel-topics\" aria-labelledby=\"channel-topics-h\">\n        <h2 id=\"channel-topics-h\">Topics covered</h2>\n        <ul class=\"channel-topics__list\" role=\"list\">{topic_items}</ul>\n      </section>"
        )
    };

    let purpose_html = match channel.purpose.as_deref() {
        Some(p) if !p.is_empty() => {
            format!(
                r#"<p class="channel-detail__purpose">{}</p>"#,
                escape_html(p)
            )
        }
        _ => String::new(),
    };

    let name_esc = escape_html(&channel.name);
    let owner_esc = escape_html(channel.owner_type.as_deref().unwrap_or(""));
    let badge_esc = escape_html(owner_badge(channel.owner_type.as_deref()));
    let href_esc = safe_url(channel.url.as_deref());

    let body = format!(
        concat!(
            "<main>\n",
            "  <article class=\"channel-detail\">\n",
            "    <nav class=\"channel-breadcrumb\" aria-label=\"Breadcrumb\">\n",
            "      <ol class=\"channel-breadcrumb__list\">\n",
            "        <li><a href=\"/\">Home</a></li>\n",
            "        <li><a href=\"/channels/\">Channels</a></li>\n",
            "        <li aria-current=\"page\">{name_esc}</li>\n",
            "      </ol>\n",
            "    </nav>\n",
            "    <header class=\"channel-detail__header\">\n",
            "      <h1 class=\"channel-detail__title\">{name_esc}</h1>\n",
            "      <span class=\"channel-detail__badge\" data-owner=\"{owner_esc}\">{badge_esc}</span>\n",
            "      {purpose_html}\n",
            "      <a class=\"channel-detail__link\" href=\"{href_esc}\" rel=\"noopener\" target=\"_blank\">Visit channel</a>\n",
            "    </header>\n",
            "    {topics_section}\n",
            "  </article>\n",
            "</main>",
        ),
        name_esc = name_esc,
        owner_esc = owner_esc,
        badge_esc = badge_esc,
        purpose_html = purpose_html,
        href_esc = href_esc,
        topics_section = topics_section,
    );

    let content_hash = sha256_hex(body.as_bytes());
    Ok(RenderedBody { body, content_hash })
}
