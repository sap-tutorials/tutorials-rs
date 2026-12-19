//! Concept detail HTML body renderer and meta description generator.
//!
//! Byte-for-byte port of `srv/lib/templates/concept-detail.ejs`,
//! `srv/lib/concept-detail-render.js`, and `conceptMetaDescription`/`stripMarkdown`
//! from `srv/lib/publish-concepts.js`.

use crate::escape::{encode_uri_component, escape_html};
use crate::markdown::render_markdown;
use crate::models::{CatalogRenderError, ConceptInput, RenderedBody};
use regex::Regex;
use std::fmt::Write as _;
use std::sync::LazyLock;
use tutorials_shell::sha256_hex;

const VISIBLE_GRID_ITEMS: usize = 24;
const META_DESC_MAX: usize = 160;

static RE_MD_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[[^\]]*\]\([^)]*\)").expect("valid regex"));
static RE_MD_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[([^\]]+)\]\([^)]*\)").expect("valid regex"));
static RE_MD_CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"`([^`]+)`").expect("valid regex"));
static RE_MD_EMPH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[*_]{1,3}([^*_]+)[*_]{1,3}").expect("valid regex"));
static RE_MD_HEADING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^#{1,6}\s+").expect("valid regex"));
static RE_MD_QUOTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^>\s?").expect("valid regex"));
static RE_WS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("valid regex"));

/// Strip lightweight inline/block Markdown syntax for plain-text `<meta name="description">`.
///
/// Mirrors `publish-concepts.js#stripMarkdown` (lines 77-87).
pub fn strip_markdown(s: &str) -> String {
    let s = RE_MD_IMAGE.replace_all(s, "");
    let s = RE_MD_LINK.replace_all(&s, "$1");
    let s = RE_MD_CODE.replace_all(&s, "$1");
    let s = RE_MD_EMPH.replace_all(&s, "$1");
    let s = RE_MD_HEADING.replace_all(&s, "");
    let s = RE_MD_QUOTE.replace_all(&s, "");
    let s = RE_WS.replace_all(&s, " ");
    s.trim().to_owned()
}

fn truncate_description(s: &str) -> String {
    if s.chars().count() <= META_DESC_MAX {
        return s.to_owned();
    }
    let prefix: String = s.chars().take(META_DESC_MAX - 1).collect();
    format!("{}…", prefix.trim_end())
}

/// Build the `<meta name="description">` text for a concept page.
///
/// Mirrors `publish-concepts.js#conceptMetaDescription` (lines 56-65).
pub fn concept_meta_description(concept: &ConceptInput) -> String {
    if let Some(desc) = concept.description.as_deref() {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            return truncate_description(&strip_markdown(trimmed));
        }
    }
    let name = &concept.name;
    let n = concept.teaches.len();
    let synthesized = if n > 0 {
        let plural = if n == 1 { "" } else { "s" };
        format!(
            "Explore {name} on SAP Developer Center: {n} hands-on tutorial{plural}, prerequisites, and related concepts."
        )
    } else {
        format!(
            "Learn about {name} on SAP Developer Center — hands-on SAP tutorials, prerequisites, and related concepts."
        )
    };
    truncate_description(&synthesized)
}

/// Render an external-link card, checking literal `https://` / `http://` prefixes.
///
/// `meta_html` must already be HTML-escaped by the caller.
fn external_card(
    slug: &str,
    title: &str,
    url: Option<&str>,
    type_label: &str,
    slug_attr: &str,
    meta_html: &str,
) -> String {
    let safe_url = url.filter(|u| u.starts_with("https://") || u.starts_with("http://"));
    let escaped_title = escape_html(title);
    let escaped_slug = escape_html(slug);

    if let Some(href) = safe_url {
        let escaped_href = escape_html(href);
        let mut out = String::with_capacity(200);
        let _ = write!(
            out,
            r#"<li><a class="concept-card" href="{escaped_href}" target="_blank" rel="noopener" {slug_attr}="{escaped_slug}"><span class="concept-card__type concept-card__type--external">{type_label} <span class="kg-link-out" aria-hidden="true">↗</span></span><span class="concept-card__title">{escaped_title}</span>"#
        );
        if !meta_html.is_empty() {
            let _ = write!(
                out,
                r#"<span class="concept-card__meta">{meta_html}</span>"#
            );
        }
        out.push_str("</a></li>");
        out
    } else {
        format!(
            r#"<li><span class="concept-card" {slug_attr}="{escaped_slug}"><span class="concept-card__type concept-card__type--external">{type_label}</span><span class="concept-card__title">{escaped_title}</span></span></li>"#
        )
    }
}

/// Render a card grid capped at 24 visible items, placing overflow in a `<details>` collapse.
fn render_capped_grid<T, F>(items: &[T], mut render_item: F, label: &str) -> String
where
    F: FnMut(&T) -> String,
{
    let split = items.len().min(VISIBLE_GRID_ITEMS);
    let head = &items[..split];
    let rest = &items[split..];

    let mut out = String::from(r#"<ul class="concept-card-grid">"#);
    for item in head {
        out.push_str(&render_item(item));
    }
    out.push_str("</ul>");

    if !rest.is_empty() {
        let _ = write!(
            out,
            r#"<details class="concept-card-grid__more"><summary>Show all {} {}</summary><ul class="concept-card-grid">"#,
            escape_html(&items.len().to_string()),
            escape_html(label),
        );
        for item in rest {
            out.push_str(&render_item(item));
        }
        out.push_str("</ul></details>");
    }
    out
}

fn push_external_section<T, F>(
    out: &mut String,
    section_attr: &str,
    escaped_concept_slug: &str,
    heading: &str,
    ul_class: &str,
    items: &[T],
    mut render_card: F,
) where
    F: FnMut(&T) -> String,
{
    if items.is_empty() {
        out.push_str("  \n\n");
        return;
    }
    let _ = write!(
        out,
        "  \n  <section class=\"concept-page__section\" data-kg-section=\"{section_attr}\" data-concept-slug=\"{escaped_concept_slug}\">\n    <h2>{heading}</h2>\n    <ul class=\"{ul_class}\">\n      "
    );
    for item in items {
        out.push_str("\n      ");
        out.push_str(&render_card(item));
        out.push_str("\n      ");
    }
    out.push_str("\n    </ul>\n  </section>\n  \n\n");
}

fn non_empty(opt: Option<&str>) -> Option<&str> {
    opt.filter(|s| !s.is_empty())
}

/// Render a concept detail page `<main>` body fragment and its SHA-256 hex digest.
///
/// Output matches `srv/lib/concept-detail-render.js` (`concept-detail.ejs`) byte-for-byte.
pub fn render_concept_detail(concept: &ConceptInput) -> Result<RenderedBody, CatalogRenderError> {
    if concept.slug.is_empty() {
        return Err(CatalogRenderError::MissingField {
            context: "render_concept_detail",
            field: "concept.slug",
        });
    }
    if concept.name.is_empty() {
        return Err(CatalogRenderError::MissingField {
            context: "render_concept_detail",
            field: "concept.name",
        });
    }

    let slug_esc = escape_html(&concept.slug);
    let name_esc = escape_html(&concept.name);
    let slug_uri_esc = escape_html(&encode_uri_component(&concept.slug));

    let mut out = String::with_capacity(2048);
    let _ = write!(
        out,
        concat!(
            "<main><article class=\"concept-page\" data-concept-slug=\"{slug_esc}\">\n",
            "  <header class=\"concept-page__header\">\n",
            "    <nav class=\"concept-page__breadcrumb\" aria-label=\"breadcrumb\">\n",
            "      <a href=\"/\">Home</a> / <a href=\"/concepts/\">Concepts</a> / {name_esc}\n",
            "    </nav>\n",
            "    <h1 class=\"concept-page__title\">{name_esc}</h1>\n",
            "    <p class=\"concept-page__graph-link\">\n",
            "      <a href=\"/explore/?focus=c:{slug_uri_esc}\">Explore in Knowledge Graph →</a>\n",
            "    </p>\n",
            "  </header>\n\n",
        ),
        slug_esc = slug_esc,
        name_esc = name_esc,
        slug_uri_esc = slug_uri_esc,
    );

    // Optional approved Markdown definition section (#2426)
    if let Some(desc) = concept
        .description
        .as_deref()
        .filter(|d| !d.trim().is_empty())
    {
        let rendered_md = render_markdown(desc);
        let _ = write!(
            out,
            "  \n  \n  \n  \n  <section class=\"concept-page__definition\" aria-label=\"Definition\">\n    {rendered_md}\n  </section>\n  \n\n"
        );
    } else {
        out.push_str("  \n\n");
    }

    // "About this page" affordance + EJS externalCard helper block whitespace
    let _ = write!(
        out,
        concat!(
            "  <aside class=\"concept-page__about\">\n",
            "    <details>\n",
            "      <summary>About this page</summary>\n",
            "      <p>This page brings together SAP tutorials, documentation, and related\n",
            "         concepts for <strong>{name_esc}</strong>, drawn from the SAP Developer\n",
            "         knowledge graph. <a href=\"/concepts/\">Browse all concepts</a>.</p>\n",
            "    </details>\n",
            "  </aside>\n\n  \n\n",
        ),
        name_esc = name_esc,
    );

    // 1. Tutorials that teach this
    if !concept.teaches.is_empty() {
        let grid = render_capped_grid(
            &concept.teaches,
            |t| {
                let exp = non_empty(t.experience_tag.as_deref());
                let steps = t.step_count.filter(|&n| n != 0);
                let mut meta = String::new();
                if exp.is_some() || steps.is_some() {
                    meta.push_str(r#"<span class="concept-card__meta">"#);
                    if let Some(e) = exp {
                        let _ = write!(
                            meta,
                            r#"<span class="kg-difficulty">{}</span>"#,
                            escape_html(e)
                        );
                    }
                    if exp.is_some() && steps.is_some() {
                        meta.push_str(" · ");
                    }
                    if let Some(n) = steps {
                        let plural = if n == 1 { "" } else { "s" };
                        let _ = write!(meta, "{} step{plural}", escape_html(&n.to_string()));
                    }
                    meta.push_str("</span>");
                }
                format!(
                    r#"<li><a class="concept-card" href="/tutorials/{}/"><span class="concept-card__type concept-card__type--tutorial">Tutorial</span><span class="concept-card__title">{}</span>{meta}</a></li>"#,
                    escape_html(&t.slug),
                    escape_html(&t.title),
                )
            },
            "tutorials",
        );
        let _ = write!(
            out,
            "  \n  <section class=\"concept-page__section\">\n    <h2>Tutorials that teach this</h2>\n    {grid}\n  </section>\n  \n\n"
        );
    } else {
        out.push_str("  \n\n");
    }

    // 2. Learning journeys covering this
    push_external_section(
        &mut out,
        "learning-journeys",
        &slug_esc,
        "Learning journeys covering this",
        "concept-card-grid",
        &concept.learning_journeys,
        |lj| {
            let level = non_empty(lj.level.as_deref());
            let dur = non_empty(lj.duration_hours.as_deref());
            let mut meta = String::new();
            if let Some(l) = level {
                let _ = write!(
                    meta,
                    r#"<span class="kg-difficulty">{}</span>"#,
                    escape_html(l)
                );
            }
            if level.is_some() && dur.is_some() {
                meta.push_str(" · ");
            }
            if let Some(d) = dur {
                let _ = write!(meta, "{}h", escape_html(d));
            }
            external_card(
                &lj.slug,
                &lj.title,
                lj.url.as_deref(),
                "Learning Journey",
                "data-journey-slug",
                &meta,
            )
        },
    );

    // 3. Docs explaining this concept
    push_external_section(
        &mut out,
        "help-docs",
        &slug_esc,
        "Docs explaining this concept",
        "concept-card-grid kg-help-doc-list",
        &concept.help_docs,
        |hd| {
            let meta = non_empty(hd.source_label.as_deref())
                .map(|s| format!(r#"<span class="kg-help-source">{}</span>"#, escape_html(s)))
                .unwrap_or_default();
            external_card(
                &hd.slug,
                &hd.title,
                hd.url.as_deref(),
                "Doc",
                "data-help-doc-slug",
                &meta,
            )
        },
    );

    // 4. Blog posts discussing this
    push_external_section(
        &mut out,
        "blog-posts",
        &slug_esc,
        "Blog posts discussing this",
        "concept-card-grid",
        &concept.blog_posts,
        |bp| {
            let meta = non_empty(bp.author_name.as_deref())
                .map(|a| format!("by {}", escape_html(a)))
                .unwrap_or_default();
            external_card(
                &bp.slug,
                &bp.title,
                bp.url.as_deref(),
                "Blog",
                "data-blog-slug",
                &meta,
            )
        },
    );

    // 5. Discovery missions teaching this
    push_external_section(
        &mut out,
        "discovery-missions",
        &slug_esc,
        "Discovery missions teaching this",
        "concept-card-grid",
        &concept.discovery_missions,
        |dm| {
            let effort = non_empty(dm.effort_level.as_deref());
            let cat = non_empty(dm.category_label.as_deref());
            let mut meta = String::new();
            if let Some(e) = effort {
                let _ = write!(meta, "effort {}", escape_html(e));
            }
            if effort.is_some() && cat.is_some() {
                meta.push_str(" · ");
            }
            if let Some(c) = cat {
                meta.push_str(&escape_html(c));
            }
            external_card(
                &dm.slug,
                &dm.title,
                dm.url.as_deref(),
                "Mission",
                "data-mission-slug",
                &meta,
            )
        },
    );

    // 6. Videos teaching this
    push_external_section(
        &mut out,
        "videos",
        &slug_esc,
        "Videos teaching this",
        "concept-card-grid",
        &concept.videos,
        |v| {
            let meta = non_empty(v.channel_title.as_deref())
                .map(|c| format!("by {}", escape_html(c)))
                .unwrap_or_default();
            external_card(
                &v.slug,
                &v.title,
                v.url.as_deref(),
                "Video",
                "data-video-slug",
                &meta,
            )
        },
    );

    // 7. Official reference documentation
    push_external_section(
        &mut out,
        "api-docs",
        &slug_esc,
        "Official reference documentation",
        "concept-card-grid",
        &concept.api_docs,
        |a| {
            let cat = non_empty(a.category.as_deref());
            let api_type = non_empty(a.api_type.as_deref());
            let mut meta = String::new();
            if let Some(c) = cat {
                meta.push_str(&escape_html(c));
            }
            if cat.is_some() && api_type.is_some() {
                meta.push_str(" · ");
            }
            if let Some(t) = api_type {
                let _ = write!(
                    meta,
                    r#"<span class="kg-api-type">{}</span>"#,
                    escape_html(t)
                );
            }
            external_card(
                &a.slug,
                &a.title,
                a.url.as_deref(),
                "API Doc",
                "data-api-doc-slug",
                &meta,
            )
        },
    );

    // 8. Code samples embodying this
    push_external_section(
        &mut out,
        "samples",
        &slug_esc,
        "Code samples embodying this",
        "concept-card-grid",
        &concept.samples,
        |s| {
            let meta = non_empty(s.language.as_deref())
                .map(|l| format!(r#"<span class="kg-language">{}</span>"#, escape_html(l)))
                .unwrap_or_default();
            external_card(
                &s.slug,
                &s.title,
                s.url.as_deref(),
                "Sample",
                "data-sample-slug",
                &meta,
            )
        },
    );

    // 9. Upcoming hands-on events
    push_external_section(
        &mut out,
        "community-events",
        &slug_esc,
        "Upcoming hands-on events",
        "concept-card-grid",
        &concept.community_events,
        |e| {
            let meta = non_empty(e.location.as_deref())
                .map(|l| {
                    format!(
                        r#"<span class="kg-event-location">{}</span>"#,
                        escape_html(l)
                    )
                })
                .unwrap_or_default();
            external_card(
                &e.slug,
                &e.title,
                e.url.as_deref(),
                "Event",
                "data-community-event-slug",
                &meta,
            )
        },
    );

    // 10. Prerequisites (requires)
    if !concept.requires.is_empty() {
        let grid = render_capped_grid(
            &concept.requires,
            |r| {
                let body_span = non_empty(r.description.as_deref())
                    .map(|d| {
                        format!(
                            r#"<span class="concept-card__body">{}</span>"#,
                            escape_html(d)
                        )
                    })
                    .unwrap_or_default();
                format!(
                    r#"<li><a class="concept-card" href="/concepts/{}/"><span class="concept-card__type concept-card__type--concept">Concept</span><span class="concept-card__title">{}</span>{body_span}</a></li>"#,
                    escape_html(&r.slug),
                    escape_html(&r.title),
                )
            },
            "prerequisites",
        );
        let _ = write!(
            out,
            "  \n  <section class=\"concept-page__section\">\n    <h2>Prerequisites</h2>\n    {grid}\n  </section>\n  \n\n"
        );
    } else {
        out.push_str("  \n\n");
    }

    // 11. Concepts that build on this (requiredBy)
    if !concept.required_by.is_empty() {
        let grid = render_capped_grid(
            &concept.required_by,
            |r| {
                format!(
                    r#"<li><a class="concept-card" href="/concepts/{}/"><span class="concept-card__type concept-card__type--concept">Concept</span><span class="concept-card__title">{}</span></a></li>"#,
                    escape_html(&r.slug),
                    escape_html(&r.title),
                )
            },
            "concepts",
        );
        let _ = write!(
            out,
            "  \n  <section class=\"concept-page__section\">\n    <h2>Concepts that build on this</h2>\n    {grid}\n  </section>\n  \n\n"
        );
    } else {
        out.push_str("  \n\n");
    }

    // 12. Related concepts (relatedTo)
    if !concept.related_to.is_empty() {
        let grid = render_capped_grid(
            &concept.related_to,
            |r| {
                format!(
                    r#"<li><a class="concept-card" href="/concepts/{}/"><span class="concept-card__type concept-card__type--concept">Concept</span><span class="concept-card__title">{}</span></a></li>"#,
                    escape_html(&r.slug),
                    escape_html(&r.title),
                )
            },
            "related concepts",
        );
        let _ = write!(
            out,
            "  \n  <section class=\"concept-page__section\">\n    <h2>Related concepts</h2>\n    {grid}\n  </section>\n  \n\n"
        );
    } else {
        out.push_str("  \n\n");
    }

    // Telemetry marker + closing tags
    out.push_str("  <div class=\"kg-telemetry\" data-render-source=\"cap\" hidden></div>\n</article>\n</main>");

    let content_hash = sha256_hex(out.as_bytes());
    Ok(RenderedBody {
        body: out,
        content_hash,
    })
}
