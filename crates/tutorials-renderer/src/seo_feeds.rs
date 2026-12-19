//! Zero-Hugo SEO & LLM catalog generators (`sitemap.xml`, `llms.txt`, `llms-full.txt`).
//!
//! Byte-compatible parity with:
//! - `hugo/layouts/_default/sitemap.xml`
//! - `hugo/layouts/_default/llms.txt`
//! - `hugo/layouts/_default/llmsfull.txt`
//! - `test/smoke/seo-files.test.js`
//! - `scripts/check-sitemap-tutorials.cjs`

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::markdown::extract_plain_body_text;

/// Page classification controlling `<changefreq>`, `<priority>`, and `<xhtml:link>` emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SitemapKind {
    Homepage,
    Tutorial,
    Mission,
    Group,
    Other,
}

/// One candidate URL entry for [`generate_sitemap_xml`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SitemapEntry {
    pub path: String,
    pub kind: SitemapKind,
    #[serde(default)]
    pub lastmod: Option<String>,
    #[serde(default)]
    pub is_private: bool,
}

/// Tag/category tutorial count entry for [`generate_llms_txt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LlmsCategoryCount {
    pub slug: String,
    pub label: String,
    pub count: usize,
}

/// Input to [`generate_llms_txt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LlmsIndexInput {
    pub origin: String,
    pub categories: Vec<LlmsCategoryCount>,
}

/// One tutorial entry for [`generate_llms_full_txt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LlmsTutorialEntry {
    pub slug: String,
    pub title: String,
    pub level: String,
    pub time_minutes: i32,
    pub tags: Vec<String>,
    pub description: String,
    pub author: String,
    #[serde(default)]
    pub lastmod_date: Option<String>,
    #[serde(default)]
    pub is_private: bool,
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn normalize_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// Generate `sitemap.xml` with exact parity to `hugo/layouts/_default/sitemap.xml`.
///
/// - Excludes entries where `is_private == true` and the bare `/tutorials/` index.
/// - Emits `<xhtml:link rel="alternate" type="text/markdown" href="...md"/>` for
///   `SitemapKind::Tutorial`.
/// - Assigns exact `<changefreq>` & `<priority>` per [`SitemapKind`].
#[must_use]
pub fn generate_sitemap_xml(origin: &str, entries: &[SitemapEntry]) -> String {
    let origin_clean = origin.trim().trim_end_matches('/');
    let mut out = String::with_capacity(entries.len() * 192 + 256);

    out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n");
    out.push_str(
        "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n",
    );

    for entry in entries {
        if entry.is_private {
            continue;
        }
        let norm_path = normalize_path(&entry.path);
        // Exclude bare /tutorials/ index (404s under CAP approuter routing).
        if norm_path == "/tutorials/" || norm_path == "/tutorials" {
            continue;
        }

        let loc = format!("{origin_clean}{norm_path}");
        let loc_xml = xml_escape(&loc);

        out.push_str("  <url>\n");
        let _ = writeln!(out, "    <loc>{loc_xml}</loc>");

        if entry.kind == SitemapKind::Tutorial {
            let md_loc = format!("{origin_clean}{}.md", norm_path.trim_end_matches('/'));
            let _ = writeln!(
                out,
                "    <xhtml:link rel=\"alternate\" type=\"text/markdown\" href=\"{}\"/>",
                xml_escape(&md_loc)
            );
        }

        if let Some(lm) = entry
            .lastmod
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = writeln!(out, "    <lastmod>{}</lastmod>", xml_escape(lm));
        }

        let (changefreq, priority) = match entry.kind {
            SitemapKind::Homepage => ("daily", "1.0"),
            SitemapKind::Tutorial => ("weekly", "0.8"),
            SitemapKind::Mission | SitemapKind::Group => ("weekly", "0.7"),
            SitemapKind::Other => ("monthly", "0.5"),
        };
        let _ = writeln!(
            out,
            "    <changefreq>{changefreq}</changefreq><priority>{priority}</priority>"
        );
        out.push_str("  </url>\n");
    }

    out.push_str("</urlset>\n");
    out
}

/// Generate `/llms.txt` index with exact parity to `hugo/layouts/_default/llms.txt`.
#[must_use]
pub fn generate_llms_txt(input: &LlmsIndexInput) -> String {
    let origin = input.origin.trim().trim_end_matches('/');
    let mut out = String::with_capacity(2048);

    out.push_str("# SAP Developers Tutorials\n\n");
    out.push_str(
        "> Official tutorial platform for SAP technologies. Step-by-step tutorials, missions (multi-tutorial learning paths), and reference content for SAP Business AI Platform, ABAP Cloud, CAP, Fiori, HANA Cloud, and integration.\n\n",
    );
    out.push_str(
        "Content policy: Citation in AI search and answer use cases is welcome. Use for model training is not.\n",
    );
    let _ = writeln!(out, "See {origin}/AGENTS.md.\n");

    out.push_str("## Missions\n\n");
    out.push_str(
        "Missions are multi-tutorial learning paths served dynamically from the catalog.\n",
    );
    out.push_str("Browse the full, up-to-date list at the mission index below.\n\n");
    let _ = writeln!(
        out,
        "- Mission index: {origin}/tutorial-navigator/?type=mission\n"
    );

    out.push_str("## Tutorial Categories\n\n");
    for cat in input.categories.iter().take(30) {
        let _ = writeln!(
            out,
            "- [{}]({origin}/tags/{}/) — {} tutorials",
            cat.label,
            cat.slug.trim().trim_matches('/'),
            cat.count
        );
    }
    if !input.categories.is_empty() {
        out.push('\n');
    }

    out.push_str("## Reference\n\n");
    let _ = writeln!(out, "- Tutorial index: {origin}/tutorials/");
    let _ = writeln!(
        out,
        "- Mission index: {origin}/tutorial-navigator/?type=mission"
    );
    let _ = writeln!(
        out,
        "- Full machine-readable catalog: {origin}/llms-full.txt"
    );
    let _ = writeln!(out, "- Navigable site map: {origin}/sitemap.md");
    let _ = writeln!(out, "- Sitemap: {origin}/sitemap.xml");

    out
}

/// Generate `/llms-full.txt` machine-readable catalog with exact parity to
/// `hugo/layouts/_default/llmsfull.txt`.
#[must_use]
pub fn generate_llms_full_txt(origin: &str, tutorials: &[LlmsTutorialEntry]) -> String {
    let origin_clean = origin.trim().trim_end_matches('/');
    let mut out = String::with_capacity(tutorials.len() * 256 + 512);

    out.push_str("# SAP Developers Tutorials — Full Catalog\n\n");
    out.push_str(
        "> Machine-readable catalog of every tutorial and mission. Format: one entry per resource, separated by blank lines.\n\n",
    );
    let _ = writeln!(out, "Content policy: see {origin_clean}/AGENTS.md\n");

    out.push_str("# Missions\n\n");
    out.push_str(
        "Missions are multi-tutorial learning paths served dynamically from the catalog.\n",
    );
    out.push_str("Browse the full, up-to-date list at the mission index below.\n\n");
    let _ = writeln!(
        out,
        "- Mission index: {origin_clean}/tutorial-navigator/?type=mission\n"
    );

    out.push_str("# Tutorials\n");

    for tut in tutorials {
        if tut.is_private {
            continue;
        }
        let slug = tut.slug.trim().trim_matches('/');
        let plain_desc = extract_plain_body_text(&tut.description);
        let tags_joined = tut.tags.join(", ");

        out.push('\n');
        let _ = writeln!(out, "URL: {origin_clean}/tutorials/{slug}/");
        let _ = writeln!(out, "Markdown: {origin_clean}/tutorials/{slug}.md");
        let _ = writeln!(out, "Title: {}", tut.title.trim());
        out.push_str("Type: Tutorial\n");
        let _ = writeln!(out, "Level: {}", tut.level.trim());
        let _ = writeln!(out, "Time: {} minutes", tut.time_minutes);
        let _ = writeln!(out, "Tags: {tags_joined}");
        let _ = writeln!(out, "Description: {plain_desc}");
        let _ = writeln!(out, "Author: {}", tut.author.trim());
        if let Some(date) = tut
            .lastmod_date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = writeln!(out, "Last updated: {date}");
        }
    }

    out
}
