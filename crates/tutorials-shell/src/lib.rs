//! HTML chrome shell parsing, metadata/SEO/JSON-LD composition, and hashing.
//!
//! Byte-compatible port of `packages/content/chrome-shell.js` and
//! `packages/core/semaphore-tags.js` (`formatSmTechIds`) from `tutorials-ims`.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::LazyLock;
use thiserror::Error;

/// Canonical public origin used for derived canonical/og:url/JSON-LD URLs.
pub const CANONICAL_ORIGIN: &str = "https://developers.sap.com";

/// Shell splice marker emitted by Hugo's `_shell` layout.
pub const SHELL_MARKER: &str = "<!-- MAIN -->";

/// ContentFiles slug storing the published chrome shell.
pub const SHELL_SLUG: &str = "__shell__";

/// Indexable robots directive replacing the utility `_shell` page's `noindex` (#1795).
pub const INDEXABLE_ROBOTS: &str =
    "index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1";

/// Errors produced when parsing a raw `__shell__` HTML document.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ShellError {
    #[error("shell missing {SHELL_MARKER}")]
    MissingMarker,
    #[error("shell has duplicate {SHELL_MARKER}")]
    DuplicateMarker,
}

/// Pre-split `__shell__` HTML halves around `<!-- MAIN -->`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedShell {
    pub before: String,
    pub after: String,
}

/// Per-page metadata injected into `<head>` and chrome elements by [`compose_shell`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageMeta {
    pub kind: String,
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub canonical_url: Option<String>,
    #[serde(default)]
    pub sm_tech_ids: Vec<String>,
}

/// Compute lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute `sha256(before + "\0" + after)` matching `publish-concepts.js#shellHash`.
pub fn shell_hash(shell: &ParsedShell) -> String {
    let mut hasher = Sha256::new();
    hasher.update(shell.before.as_bytes());
    hasher.update([0u8]);
    hasher.update(shell.after.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute `sha256(conceptInputDigest + "\0" + shellHash)` matching `publish-concepts.js#computePhaseToken`.
pub fn compute_phase_token(concept_input_digest: &str, shell: &ParsedShell) -> String {
    let sh = shell_hash(shell);
    let mut hasher = Sha256::new();
    hasher.update(concept_input_digest.as_bytes());
    hasher.update([0u8]);
    hasher.update(sh.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Canonical subset of `PageMeta` serialized inside [`compute_body_hash`].
///
/// Field order matches JS `publish-concepts.js`: `{ kind, slug, title, description }`
/// (plus `smTechIds` when non-empty for topics so tag metadata changes invalidate the body hash).
#[derive(Serialize)]
struct BodyHashMeta<'a> {
    kind: &'a str,
    slug: &'a str,
    title: &'a str,
    description: &'a str,
    #[serde(rename = "smTechIds", skip_serializing_if = "Option::is_none")]
    sm_tech_ids: Option<&'a [String]>,
}

/// Compute per-page body delta hash: `sha256(body + "\0" + JSON.stringify(meta))`.
///
/// Matches `publish-concepts.js#computeConceptBodyHash` byte-for-byte for concepts
/// (where `sm_tech_ids` is empty) and extends cleanly to topics/channels.
pub fn compute_body_hash(body: &str, meta: &PageMeta) -> String {
    let hash_meta = BodyHashMeta {
        kind: &meta.kind,
        slug: &meta.slug,
        title: &meta.title,
        description: meta.description.as_deref().unwrap_or(""),
        sm_tech_ids: if meta.sm_tech_ids.is_empty() {
            None
        } else {
            Some(&meta.sm_tech_ids)
        },
    };
    let meta_json = serde_json::to_string(&hash_meta).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    hasher.update([0u8]);
    hasher.update(meta_json.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Split a shell HTML string on `<!-- MAIN -->`. Errors on missing or duplicate markers.
pub fn parse_shell(html: &str) -> Result<ParsedShell, ShellError> {
    let Some(idx) = html.find(SHELL_MARKER) else {
        return Err(ShellError::MissingMarker);
    };
    let after_start = idx + SHELL_MARKER.len();
    if html[after_start..].contains(SHELL_MARKER) {
        return Err(ShellError::DuplicateMarker);
    }
    Ok(ParsedShell {
        before: html[..idx].to_owned(),
        after: html[after_start..].to_owned(),
    })
}

/// Attribute-escape helper matching `chrome-shell.js#escapeAttr` (`&`, `<`, `>`, `"` only).
pub fn escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

/// Format `<meta name="sm_tech_ids">` content value matching `semaphore-tags.js#formatSmTechIds`.
pub fn format_sm_tech_ids(ids: &[String], locale: &str) -> String {
    if ids.is_empty() {
        return String::new();
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut deduped: Vec<&str> = Vec::with_capacity(ids.len());
    for raw in ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !seen.insert(trimmed) {
            continue;
        }
        deduped.push(trimmed);
    }
    if deduped.is_empty() {
        return String::new();
    }
    format!("{locale},{}", deduped.join(","))
}

/// Derive the canonical public URL for a composed page from [`PageMeta`].
pub fn canonical_url_for(meta: &PageMeta) -> Option<String> {
    if let Some(ref custom) = meta.canonical_url
        && !custom.is_empty()
    {
        return Some(custom.clone());
    }
    let slug = meta.slug.as_str();
    match meta.kind.as_str() {
        "concept" => Some(format!("{CANONICAL_ORIGIN}/concepts/{slug}/")),
        "concepts-index" => Some(format!("{CANONICAL_ORIGIN}/concepts/")),
        "group" | "mission" | "tutorial" => Some(format!("{CANONICAL_ORIGIN}/tutorials/{slug}/")),
        "puzzle" => Some(format!("{CANONICAL_ORIGIN}/puzzles/{slug}/")),
        "puzzles-index" => Some(format!("{CANONICAL_ORIGIN}/puzzles/")),
        "topics-index" => Some(format!("{CANONICAL_ORIGIN}/topics/")),
        "topic" => Some(format!("{CANONICAL_ORIGIN}/topics/{slug}/")),
        "channel" => Some(format!("{CANONICAL_ORIGIN}/channels/{slug}/")),
        _ => None,
    }
}

#[derive(Serialize)]
struct BreadcrumbList<'a> {
    #[serde(rename = "@context")]
    context: &'a str,
    #[serde(rename = "@type")]
    kind: &'a str,
    #[serde(rename = "itemListElement")]
    item_list_element: Vec<BreadcrumbItem<'a>>,
}

#[derive(Serialize)]
struct BreadcrumbItem<'a> {
    #[serde(rename = "@type")]
    kind: &'a str,
    position: usize,
    name: &'a str,
    item: &'a str,
}

/// Build the compact BreadcrumbList JSON-LD payload (`<` escaped as `\u003c`).
///
/// Mirrors `chrome-shell.js#buildBreadcrumbJsonLd`.
pub fn build_breadcrumb_json_ld(meta: &PageMeta, canonical_url: Option<&str>) -> Option<String> {
    let home = format!("{CANONICAL_ORIGIN}/");
    let tutorials_root = format!("{CANONICAL_ORIGIN}/tutorials/");
    let concepts_root = format!("{CANONICAL_ORIGIN}/concepts/");
    let puzzles_root = format!("{CANONICAL_ORIGIN}/puzzles/");
    let topics_root = format!("{CANONICAL_ORIGIN}/topics/");
    let channels_root = format!("{CANONICAL_ORIGIN}/channels/");
    let leaf = meta.title.as_str();
    let url = canonical_url.unwrap_or("");

    let mut crumbs: Vec<(&str, &str)> = vec![("Home", home.as_str())];
    match meta.kind.as_str() {
        "group" | "mission" | "tutorial" => {
            crumbs.push(("Tutorials", tutorials_root.as_str()));
            crumbs.push((leaf, url));
        }
        "concept" => {
            crumbs.push(("Concepts", concepts_root.as_str()));
            crumbs.push((leaf, url));
        }
        "concepts-index" => {
            crumbs.push(("Concepts", concepts_root.as_str()));
        }
        "puzzle" => {
            crumbs.push(("Puzzles", puzzles_root.as_str()));
            crumbs.push((leaf, url));
        }
        "puzzles-index" => {
            crumbs.push(("Puzzles", puzzles_root.as_str()));
        }
        "topics-index" => {
            crumbs.push(("Topics", topics_root.as_str()));
        }
        "topic" => {
            crumbs.push(("Topics", topics_root.as_str()));
            crumbs.push((leaf, url));
        }
        "channel" => {
            crumbs.push(("Channels", channels_root.as_str()));
            crumbs.push((leaf, url));
        }
        _ => return None,
    }

    let payload = BreadcrumbList {
        context: "https://schema.org",
        kind: "BreadcrumbList",
        item_list_element: crumbs
            .into_iter()
            .enumerate()
            .map(|(i, (name, item))| BreadcrumbItem {
                kind: "ListItem",
                position: i + 1,
                name,
                item,
            })
            .collect(),
    };
    let json = serde_json::to_string(&payload).ok()?;
    Some(json.replace('<', "\\u003c"))
}

// Precompiled static regexes matching chrome-shell.js patterns byte-for-byte.
static RE_PAGE_KIND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"data-page-kind(?:="[^"]*"|='[^']*'|=[^\s>]*)?"#).unwrap());
static RE_PAGE_SLUG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"data-page-slug(?:="[^"]*"|='[^']*'|=[^\s>]*)?"#).unwrap());
static RE_PAGE_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"data-page-title(?:="[^"]*"|='[^']*'|=[^\s>]*)?"#).unwrap());
static RE_TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<title>[^<]*</title>").unwrap());
static RE_META_DESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta name=(?:"description"|'description'|description) content="[^"]*">"#)
        .unwrap()
});
static RE_META_ROBOTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta name=(?:"robots"|'robots'|robots) content="[^"]*">"#).unwrap()
});
static RE_OG_TITLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta property=(?:"og:title"|'og:title'|og:title) content="[^"]*">"#).unwrap()
});
static RE_TW_TITLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta name=(?:"twitter:title"|'twitter:title'|twitter:title) content="[^"]*">"#)
        .unwrap()
});
static RE_OG_DESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"<meta property=(?:"og:description"|'og:description'|og:description) content="[^"]*">"#,
    )
    .unwrap()
});
static RE_TW_DESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"<meta name=(?:"twitter:description"|'twitter:description'|twitter:description) content="[^"]*">"#,
    )
    .unwrap()
});
static RE_CANONICAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"<link rel=(?:"canonical"|'canonical'|canonical) href=(?:"[^"]*"|'[^']*'|[^\s>]*)\s*/?>"#,
    )
    .unwrap()
});
static RE_OG_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta property=(?:"og:url"|'og:url'|og:url) content="[^"]*">"#).unwrap()
});
static RE_EMBED_TITLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"<span class=(?:"embed-bar__title"|'embed-bar__title'|embed-bar__title)>[^<]*</span>"#,
    )
    .unwrap()
});
static RE_BREADCRUMB_LD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"<script type=(?:"application/ld\+json"|application/ld\+json)>\{[^<]*"@type":"BreadcrumbList"[^<]*\}</script>"#,
    )
    .unwrap()
});
static RE_SM_TECH_IDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<meta name="sm_tech_ids" content="[^"]*">"#).unwrap());
static RE_REWRITTEN_DESC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<meta name="description" content="[^"]*">"#).unwrap());

/// Replace first match with a literal string (no `$1` expansion, matching JS replacement safety).
fn replace_first_literal(re: &Regex, text: &str, replacement: &str) -> String {
    re.replace(text, regex::NoExpand(replacement)).into_owned()
}

/// Compose a full HTML document from pre-split `__shell__` halves, `<main>` body HTML, and page metadata.
///
/// Mirrors `packages/content/chrome-shell.js#composeShell` byte-for-byte.
pub fn compose_shell(shell: &ParsedShell, body_html: &str, meta: &PageMeta) -> String {
    let kind = escape_attr(&meta.kind);
    let slug = escape_attr(&meta.slug);
    let title = escape_attr(&meta.title);
    let desc = escape_attr(meta.description.as_deref().unwrap_or(""));
    let url = canonical_url_for(meta);
    let url_attr = url.as_deref().map(escape_attr);

    let mut patched = replace_first_literal(
        &RE_PAGE_KIND,
        &shell.before,
        &format!(r#"data-page-kind="{kind}""#),
    );
    patched = replace_first_literal(
        &RE_PAGE_SLUG,
        &patched,
        &format!(r#"data-page-slug="{slug}""#),
    );
    patched = replace_first_literal(
        &RE_PAGE_TITLE,
        &patched,
        &format!(r#"data-page-title="{title}""#),
    );
    patched = replace_first_literal(&RE_TITLE, &patched, &format!("<title>{title}</title>"));
    patched = replace_first_literal(
        &RE_META_DESC,
        &patched,
        &format!(r#"<meta name="description" content="{desc}">"#),
    );
    patched = replace_first_literal(
        &RE_META_ROBOTS,
        &patched,
        &format!(r#"<meta name="robots" content="{INDEXABLE_ROBOTS}">"#),
    );
    patched = replace_first_literal(
        &RE_OG_TITLE,
        &patched,
        &format!(r#"<meta property="og:title" content="{title}">"#),
    );
    patched = replace_first_literal(
        &RE_TW_TITLE,
        &patched,
        &format!(r#"<meta name="twitter:title" content="{title}">"#),
    );

    if !desc.is_empty() {
        patched = replace_first_literal(
            &RE_OG_DESC,
            &patched,
            &format!(r#"<meta property="og:description" content="{desc}">"#),
        );
        patched = replace_first_literal(
            &RE_TW_DESC,
            &patched,
            &format!(r#"<meta name="twitter:description" content="{desc}">"#),
        );
    }

    if let Some(ref ua) = url_attr {
        patched = replace_first_literal(
            &RE_CANONICAL,
            &patched,
            &format!(r#"<link rel="canonical" href="{ua}">"#),
        );
        patched = replace_first_literal(
            &RE_OG_URL,
            &patched,
            &format!(r#"<meta property="og:url" content="{ua}">"#),
        );
    }

    patched = replace_first_literal(
        &RE_EMBED_TITLE,
        &patched,
        &format!(r#"<span class="embed-bar__title">{title}</span>"#),
    );

    if let Some(breadcrumb) = build_breadcrumb_json_ld(meta, url.as_deref()) {
        patched = replace_first_literal(
            &RE_BREADCRUMB_LD,
            &patched,
            &format!(r#"<script type="application/ld+json">{breadcrumb}</script>"#),
        );
    }

    if !meta.sm_tech_ids.is_empty() {
        let sm_content = escape_attr(&format_sm_tech_ids(&meta.sm_tech_ids, "en-US"));
        if !sm_content.is_empty() {
            patched = RE_SM_TECH_IDS.replace_all(&patched, "").into_owned();
            if let Some(m) = RE_REWRITTEN_DESC.find(&patched) {
                let mut with_sm = String::with_capacity(patched.len() + sm_content.len() + 40);
                with_sm.push_str(&patched[..m.end()]);
                with_sm.push_str(&format!(
                    r#"<meta name="sm_tech_ids" content="{sm_content}">"#
                ));
                with_sm.push_str(&patched[m.end()..]);
                patched = with_sm;
            }
        }
    }

    let mut out = String::with_capacity(patched.len() + body_html.len() + shell.after.len());
    out.push_str(&patched);
    out.push_str(body_html);
    out.push_str(&shell.after);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MINIFIED_SHELL: &str = r#"<!doctype html><html data-page-kind=generic data-page-slug data-page-title=_shell><head><title>_shell</title><meta name=description content="Site default"><meta name=robots content="noindex, nofollow"><link rel=canonical href=https://developers.sap.com/_shell/><meta property=og:title content="_shell"><meta name=twitter:title content="_shell"><meta property=og:description content="Site default"><meta name=twitter:description content="Site default"><meta property=og:url content="https://developers.sap.com/_shell/"><script type=application/ld+json>{"@context":"https://schema.org","@type":"Organization","name":"SAP"}</script><script type=application/ld+json>{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"name":"Home","item":"https://developers.sap.com/"}]}</script></head><body><span class=embed-bar__title>_shell</span><!-- MAIN --><footer>ok</footer></body></html>"#;

    #[test]
    fn parse_shell_rejects_missing_and_duplicate() {
        assert_eq!(parse_shell("<html></html>"), Err(ShellError::MissingMarker));
        assert_eq!(
            parse_shell("a<!-- MAIN -->b<!-- MAIN -->c"),
            Err(ShellError::DuplicateMarker)
        );
        let parsed = parse_shell("a<!-- MAIN -->b").unwrap();
        assert_eq!(parsed.before, "a");
        assert_eq!(parsed.after, "b");
    }

    #[test]
    fn compose_shell_rewrites_minified_chrome_and_preserves_other_jsonld() {
        let shell = parse_shell(SAMPLE_MINIFIED_SHELL).unwrap();
        let meta = PageMeta {
            kind: "concept".into(),
            slug: "sap-cap".into(),
            title: "SAP CAP & <CDS>".into(),
            description: Some("Build apps with $1 & \"CAP\".".into()),
            canonical_url: None,
            sm_tech_ids: vec![],
        };
        let html = compose_shell(&shell, "<main>Hello</main>", &meta);
        assert!(html.contains(r#"data-page-kind="concept""#));
        assert!(html.contains(r#"data-page-slug="sap-cap""#));
        assert!(html.contains(r#"data-page-title="SAP CAP &amp; &lt;CDS&gt;""#));
        assert!(html.contains("<title>SAP CAP &amp; &lt;CDS&gt;</title>"));
        assert!(html.contains(
            r#"<meta name="description" content="Build apps with $1 &amp; &quot;CAP&quot;.">"#
        ));
        assert!(html.contains(&format!(
            r#"<meta name="robots" content="{INDEXABLE_ROBOTS}">"#
        )));
        assert!(html.contains(
            r#"<link rel="canonical" href="https://developers.sap.com/concepts/sap-cap/">"#
        ));
        assert!(html.contains(
            r#"<meta property="og:url" content="https://developers.sap.com/concepts/sap-cap/">"#
        ));
        assert!(
            html.contains(r#"<span class="embed-bar__title">SAP CAP &amp; &lt;CDS&gt;</span>"#)
        );
        // Preserves Organization JSON-LD untouched
        assert!(html.contains(r#""@type":"Organization","name":"SAP""#));
        // Escapes `<` as `\u003c` inside BreadcrumbList JSON-LD
        assert!(html.contains(r#"SAP CAP & \u003cCDS>"#));
        assert!(html.contains("<main>Hello</main><footer>ok</footer>"));
    }

    #[test]
    fn compose_shell_inserts_deduped_sm_tech_ids_idempotently() {
        let shell = parse_shell(SAMPLE_MINIFIED_SHELL).unwrap();
        let meta = PageMeta {
            kind: "topic".into(),
            slug: "cap".into(),
            title: "CAP".into(),
            description: Some("Topic desc".into()),
            canonical_url: None,
            sm_tech_ids: vec![" 123 ".into(), "".into(), "456".into(), "123".into()],
        };
        let html = compose_shell(&shell, "<main>T</main>", &meta);
        assert!(html.contains(
            r#"<meta name="description" content="Topic desc"><meta name="sm_tech_ids" content="en-US,123,456">"#
        ));
    }

    #[test]
    fn body_hash_matches_js_format() {
        let meta = PageMeta {
            kind: "concept".into(),
            slug: "abap".into(),
            title: "ABAP".into(),
            description: Some("Desc".into()),
            canonical_url: None,
            sm_tech_ids: vec![],
        };
        let expected_input = "<main>x</main>\0{\"kind\":\"concept\",\"slug\":\"abap\",\"title\":\"ABAP\",\"description\":\"Desc\"}";
        assert_eq!(
            compute_body_hash("<main>x</main>", &meta),
            sha256_hex(expected_input.as_bytes())
        );
    }

    #[test]
    fn phase_token_matches_js_format() {
        let shell = ParsedShell {
            before: "B".into(),
            after: "A".into(),
        };
        let sh = sha256_hex(b"B\0A");
        assert_eq!(shell_hash(&shell), sh);
        let expected = sha256_hex(format!("digest123\0{sh}").as_bytes());
        assert_eq!(compute_phase_token("digest123", &shell), expected);
    }
}
