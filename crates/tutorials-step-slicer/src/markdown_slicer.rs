//! Pure-Rust tutorial markdown step parser and slicer.
//!
//! Direct port of:
//! - `packages/core/tutorial-markdown-steps.js` (`parseMarkdownSteps`, `stripMarkdownToText`)
//! - `packages/core/tutorial-markdown.js` (`stripImageDirectiveComments`, `absolutizeImagePaths`)
//! - `packages/mcp/tutorial-step-slicer.js` (`sliceStepMarkdown`)
//! - `scripts/parsers/directives.ts` (`renderDirectivesAsText`)

use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};

use crate::option_filter::{VariantPreferences, filter_variants};

const RAW_BASE_URL: &str = "https://raw.githubusercontent.com";
const MAX_SECONDS: u32 = 8 * 3600;

/// Returned step slice for both markdown and HTML slicing paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepSlice {
    pub slug: String,
    pub step_number: usize,
    pub step_title: String,
    pub content: String,
    pub content_format: String,
    pub text_length: usize,
    pub total_steps: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_minutes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
}

/// Repository provenance used to absolutize relative image paths to
/// `https://raw.githubusercontent.com/...`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoProvenance {
    pub repo_name: Option<String>,
    pub branch: Option<String>,
    pub slug: String,
}

/// One parsed tutorial step (cached in `StepSliceCache`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedStep {
    pub number: usize,
    pub title: String,
    pub markdown: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_minutes: Option<u32>,
    pub optional: bool,
}

// ── Compiled regexes ──────────────────────────────────────────────────────────

static FRONTMATTER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^---\n[\s\S]*?\n---(?:\n|$)").unwrap());
static VALIDATE_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[VALIDATE_\d+\]\s*$").unwrap());
static DONE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\[DONE\]\s*$").unwrap());
static H3_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^### (.+)$").unwrap());
static HEADING_ATTRS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*?)\s*\{([^}]*)\}\s*$").unwrap());
static DURATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$").unwrap());
static FENCE_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s{0,3})(`{3,}|~{3,})(.*)$").unwrap());
static FENCE_CLOSE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s{0,3})(`{3,}|~{3,})\s*$").unwrap());
static IMAGE_DIRECTIVE_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:<!--[^>]*?-->\s*)+(!\[)").unwrap());
static MARKDOWN_IMAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[([^\]]*)\]\(([^)]+)\)").unwrap());

// strip_markdown_to_text regexes
static STRIP_FENCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"```[^\n]*\n?|~~~[^\n]*\n?").unwrap());
static STRIP_IMAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[([^\]]*)\]\([^)]*\)").unwrap());
static STRIP_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[([^\]]*)\]\([^)]*\)").unwrap());
static STRIP_TICKS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`+").unwrap());
static STRIP_HEADINGS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^#{1,6}\s+").unwrap());
static STRIP_EMPHASIS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[*_>]").unwrap());
static STRIP_LIST_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*[-+]\s+").unwrap());
static COLLAPSE_WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());

// Directive rendering regexes
static CONTAINER_OPEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^ {0,3}(:{3,})([a-zA-Z][a-zA-Z0-9-]*)(?:\[([^\]]*)\])?(?:\{([^}]*)\})?\s*$")
        .unwrap()
});
static LEAF_DIRECTIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^ {0,3}::([a-zA-Z][a-zA-Z0-9-]*)(?:\[([^\]]*)\])?(?:\{([^}]*)\})?\s*$").unwrap()
});
static ATTR_KV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([a-zA-Z0-9_-]+)=(?:"([^"]*)"|'([^']*)'|(\S+))"#).unwrap());
static DIGITS_ONLY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());

// ── Fence & comment tracking ──────────────────────────────────────────────────

struct FenceTracker {
    fence_char: Option<u8>,
    fence_len: usize,
}

impl FenceTracker {
    fn new() -> Self {
        Self {
            fence_char: None,
            fence_len: 0,
        }
    }

    /// Returns `true` while inside a fenced code block (including delimiter lines).
    fn in_fence(&mut self, line: &str) -> bool {
        if self.fence_char.is_none() {
            if let Some(caps) = FENCE_OPEN_RE.captures(line) {
                let marker = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                self.fence_char = marker.as_bytes().first().copied();
                self.fence_len = marker.len();
                return true;
            }
            return false;
        }
        if let Some(caps) = FENCE_CLOSE_RE.captures(line) {
            let marker = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if marker.as_bytes().first().copied() == self.fence_char
                && marker.len() >= self.fence_len
            {
                self.fence_char = None;
                self.fence_len = 0;
                return true;
            }
        }
        true
    }
}

/// Per-line mask indicating whether a line is inside a *multi-line* `<!-- ... -->`
/// comment (fence-aware). Single-line self-contained comments are NOT masked.
fn comment_line_flags(lines: &[&str]) -> Vec<bool> {
    let mut fence = FenceTracker::new();
    let mut flags = vec![false; lines.len()];
    let mut in_comment = false;

    for (i, &line) in lines.iter().enumerate() {
        if fence.in_fence(line) {
            continue;
        }
        if in_comment {
            flags[i] = true;
            if line.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if let Some(open) = line.find("<!--") {
            // Single-line comment if `-->` appears after `<!--` on the same line.
            if line[open + 4..].contains("-->") {
                continue;
            }
            flags[i] = true;
            in_comment = true;
        }
    }

    flags
}

// ── Heading attribute parsing ─────────────────────────────────────────────────

struct HeadingAttrs {
    title: String,
    time_seconds: Option<u32>,
    optional: bool,
}

fn parse_step_heading_attrs(raw_title: &str) -> HeadingAttrs {
    let Some(caps) = HEADING_ATTRS_RE.captures(raw_title) else {
        return HeadingAttrs {
            title: raw_title.trim().to_string(),
            time_seconds: None,
            optional: false,
        };
    };

    let base = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let tokens: Vec<&str> = inner.split_whitespace().collect();
    if tokens.is_empty() {
        return HeadingAttrs {
            title: base.trim().to_string(),
            time_seconds: None,
            optional: false,
        };
    }

    let mut time_seconds: Option<u32> = None;
    let mut optional = false;
    let mut unknown = false;

    for token in tokens {
        if token == "optional" {
            optional = true;
            continue;
        }
        if let Some(dur) = token.strip_prefix("time=") {
            if let Some(m) = DURATION_RE.captures(dur) {
                if m.get(1).is_none() && m.get(2).is_none() && m.get(3).is_none() {
                    unknown = true;
                    continue;
                }
                let h: u32 = m.get(1).and_then(|v| v.as_str().parse().ok()).unwrap_or(0);
                let min: u32 = m.get(2).and_then(|v| v.as_str().parse().ok()).unwrap_or(0);
                let s: u32 = m.get(3).and_then(|v| v.as_str().parse().ok()).unwrap_or(0);
                let total = h
                    .saturating_mul(3600)
                    .saturating_add(min.saturating_mul(60))
                    .saturating_add(s);
                if total == 0 || total > MAX_SECONDS {
                    unknown = true;
                    continue;
                }
                time_seconds = Some(total);
                continue;
            }
            unknown = true;
            continue;
        }
        unknown = true;
    }

    if unknown {
        return HeadingAttrs {
            title: raw_title.trim().to_string(),
            time_seconds: None,
            optional: false,
        };
    }

    HeadingAttrs {
        title: base.trim().to_string(),
        time_seconds,
        optional,
    }
}

// ── Text & image normalization ────────────────────────────────────────────────

/// Strip authoring directive HTML comments immediately preceding a markdown image
/// (e.g. `<!-- border --> ![alt](x.png)` -> `![alt](x.png)`).
pub fn strip_image_directive_comments(content: &str) -> String {
    IMAGE_DIRECTIVE_COMMENT_RE
        .replace_all(content, "$1")
        .into_owned()
}

/// Rewrite relative markdown image paths to absolute `raw.githubusercontent.com`
/// URLs using `RepoProvenance`.
///
/// No-op unless `repo_name`, `branch`, and `slug` are all non-empty.
/// - If `repo_name` contains `'/'` (e.g. `"sap-tutorials/Tutorials"`), it is
///   used verbatim as `{owner}/{repo}`.
/// - Otherwise (e.g. `"Tutorials"` from `RepoCatalog.repo`), `"sap-tutorials/"`
///   is prepended to match `packages/core/tutorial-markdown.js`.
/// - Absolute `http://`/`https://` URLs and `../` traversal paths are left unchanged.
pub fn absolutize_image_paths(content: &str, provenance: Option<&RepoProvenance>) -> String {
    let Some(prov) = provenance else {
        return content.to_string();
    };
    let (Some(repo_raw), Some(branch_raw)) = (prov.repo_name.as_deref(), prov.branch.as_deref())
    else {
        return content.to_string();
    };
    let repo_trimmed = repo_raw.trim().trim_matches('/');
    let branch_trimmed = branch_raw.trim().trim_matches('/');
    let slug_trimmed = prov.slug.trim().trim_matches('/');
    if repo_trimmed.is_empty() || branch_trimmed.is_empty() || slug_trimmed.is_empty() {
        return content.to_string();
    }

    let owner_repo = if repo_trimmed.contains('/') {
        repo_trimmed.to_string()
    } else {
        format!("sap-tutorials/{repo_trimmed}")
    };
    let base = format!("{RAW_BASE_URL}/{owner_repo}/{branch_trimmed}/tutorials/{slug_trimmed}");

    MARKDOWN_IMAGE_RE
        .replace_all(content, |caps: &Captures<'_>| {
            let alt = &caps[1];
            let path = &caps[2];
            if path.starts_with("http://") || path.starts_with("https://") {
                return caps[0].to_string();
            }
            if path.contains("../") {
                return caps[0].to_string();
            }
            let clean = path
                .strip_prefix("./")
                .or_else(|| path.strip_prefix('/'))
                .unwrap_or(path);
            format!("![{alt}]({base}/{clean})")
        })
        .into_owned()
}

/// Best-effort markdown -> plaintext projection for `text_length` calculation
/// (parity with `stripMarkdownToText` in `packages/core/tutorial-markdown-steps.js`).
pub fn strip_markdown_to_text(md: &str) -> String {
    let s = STRIP_FENCE_RE.replace_all(md, " ");
    let s = STRIP_IMAGE_RE.replace_all(&s, "$1");
    let s = STRIP_LINK_RE.replace_all(&s, "$1");
    let s = STRIP_TICKS_RE.replace_all(&s, "");
    let s = STRIP_HEADINGS_RE.replace_all(&s, "");
    let s = STRIP_EMPHASIS_RE.replace_all(&s, "");
    let s = STRIP_LIST_RE.replace_all(&s, "");
    COLLAPSE_WS_RE.replace_all(&s, " ").trim().to_string()
}

// ── Directive text rendering (parity with scripts/parsers/directives.ts) ─────

fn parse_attr_map(attrs_raw: &str) -> Vec<(String, String)> {
    ATTR_KV_RE
        .captures_iter(attrs_raw)
        .map(|c| {
            let key = c[1].to_string();
            let val = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            (key, val)
        })
        .collect()
}

fn find_attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn render_inline_directive(name: &str, label: &str, attrs_raw: &str) -> Option<String> {
    let attrs = if attrs_raw.is_empty() {
        Vec::new()
    } else {
        parse_attr_map(attrs_raw)
    };
    match name {
        "ui" => Some(format!("**{label}**")),
        "menu" => {
            let formatted = label.replace(" > ", " → ");
            Some(format!("**{formatted}**"))
        }
        "kbd" | "help" | "api" | "since" => Some(label.to_string()),
        "icon" => Some(
            find_attr(&attrs, "label")
                .map(str::to_string)
                .unwrap_or_else(|| format!("[{label} icon]")),
        ),
        "ask" => Some(format!("Ask Joule: \"{label}\"")),
        "spoiler" => Some(format!("||{label}||")),
        "tutorial" | "mission" | "group" => Some(
            find_attr(&attrs, "label")
                .filter(|s| !s.is_empty())
                .unwrap_or(label)
                .to_string(),
        ),
        "note" => {
            if DIGITS_ONLY_RE.is_match(label) {
                Some(format!("SAP Note {label}"))
            } else {
                Some(label.to_string())
            }
        }
        _ => None,
    }
}

/// Replace registered inline directives (`:ui[...]`, `:menu[...]`, `:kbd[...]`,
/// etc.) on a single non-fenced line while skipping inline code spans.
fn render_inline_directives_in_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // Skip inline code spans (`...`, ``...``, etc.) verbatim.
        if bytes[i] == b'`' {
            let start = i;
            let mut ticks = 0;
            while i < len && bytes[i] == b'`' {
                ticks += 1;
                i += 1;
            }
            // Find matching closing run of exact length `ticks`.
            let mut closed = false;
            while i < len {
                if bytes[i] == b'`' {
                    let mut close_ticks = 0;
                    while i < len && bytes[i] == b'`' {
                        close_ticks += 1;
                        i += 1;
                    }
                    if close_ticks == ticks {
                        closed = true;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if !closed {
                // Unclosed backtick run — emit just the opening ticks and continue.
                out.push_str(&line[start..start + ticks]);
                i = start + ticks;
            } else {
                out.push_str(&line[start..i]);
            }
            continue;
        }

        // Check for `:name[label]{attrs?}` not preceded by alphanumeric or `:`.
        if bytes[i] == b':' {
            let prev_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b':'
                    && bytes[i - 1] != b'_');
            if prev_ok && let Some((replacement, end_idx)) = try_parse_inline_directive(line, i) {
                out.push_str(&replacement);
                i = end_idx;
                continue;
            }
        }

        // Copy next UTF-8 char.
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn try_parse_inline_directive(line: &str, colon_idx: usize) -> Option<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let name_start = colon_idx + 1;
    if name_start >= len || !bytes[name_start].is_ascii_alphabetic() {
        return None;
    }

    let mut pos = name_start;
    while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-') {
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'[' {
        return None;
    }
    let name = &line[name_start..pos];

    // Parse balanced `[...]` label.
    let label_start = pos + 1;
    let mut bracket_depth = 1usize;
    pos += 1;
    while pos < len && bracket_depth > 0 {
        match bytes[pos] {
            b'[' => bracket_depth += 1,
            b']' => bracket_depth -= 1,
            _ => {}
        }
        pos += 1;
    }
    if bracket_depth != 0 {
        return None;
    }
    let label = &line[label_start..pos - 1];

    // Optional `{attrs}`.
    let mut attrs_raw = "";
    if pos < len && bytes[pos] == b'{' {
        let attrs_start = pos + 1;
        let mut brace_depth = 1usize;
        pos += 1;
        while pos < len && brace_depth > 0 {
            match bytes[pos] {
                b'{' => brace_depth += 1,
                b'}' => brace_depth -= 1,
                _ => {}
            }
            pos += 1;
        }
        if brace_depth == 0 {
            attrs_raw = &line[attrs_start..pos - 1];
        } else {
            return None;
        }
    }

    let rendered = render_inline_directive(name, label, attrs_raw)?;
    Some((rendered, pos))
}

fn render_container_directive(name: &str, label: &str, body: &str) -> Option<String> {
    match name {
        "qa-only" => Some(String::new()),
        "details" | "troubleshoot" | "result" | "hint" | "solution" => {
            let mut chars = name.chars();
            let cap = match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            };
            let title = if label.is_empty() {
                String::new()
            } else {
                format!(" {label}")
            };
            Some(format!("**{cap}:{title}**\n\n{body}"))
        }
        "figure" => {
            if label.is_empty() {
                Some(body.to_string())
            } else {
                Some(format!("Figure: {label}\n\n{body}"))
            }
        }
        _ => None,
    }
}

fn render_leaf_directive(name: &str, label: &str, attrs_raw: &str) -> Option<String> {
    let attrs = if attrs_raw.is_empty() {
        Vec::new()
    } else {
        parse_attr_map(attrs_raw)
    };
    match name {
        "requires" => Some(format!("Prerequisite: {label}")),
        "diagram" => {
            let alt = find_attr(&attrs, "alt")
                .filter(|s| !s.is_empty())
                .unwrap_or(label);
            Some(alt.to_string())
        }
        "cast" => Some(format!("[Recording: {label}]")),
        "compare" => {
            let before = find_attr(&attrs, "before").unwrap_or("");
            let after = find_attr(&attrs, "after").unwrap_or("");
            Some(format!("Before: {before} / After: {after}"))
        }
        _ => None,
    }
}

/// Normalize registered v2 directives (`:ui`, `:menu`, `:kbd`, `:icon`, `:ask`,
/// `:::details`, `:::qa-only`, etc.) into readable plain markdown/text while
/// preserving code fences, inline code spans, and unknown directives verbatim.
pub fn render_directives_as_text(markdown: &str) -> String {
    if !markdown.contains(':') {
        return markdown.to_string();
    }

    let lines: Vec<&str> = markdown.split('\n').collect();
    let mut fence = FenceTracker::new();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if fence.in_fence(line) {
            out.push(line.to_string());
            i += 1;
            continue;
        }

        // Check container directive (`:::name[label]{attrs}`).
        if let Some(caps) = CONTAINER_OPEN_RE.captures(line) {
            let fence_len = caps[1].len();
            let name = &caps[2];
            let label = caps.get(3).map(|m| m.as_str()).unwrap_or("");

            // Find matching closing fence of exact length `fence_len`.
            let mut close_idx = None;
            let mut inner_fence = FenceTracker::new();
            for (j, &candidate) in lines.iter().enumerate().skip(i + 1) {
                if inner_fence.in_fence(candidate) {
                    continue;
                }
                let trimmed = candidate.trim_start_matches(' ');
                let leading_spaces = candidate.len() - trimmed.len();
                if leading_spaces <= 3 {
                    let colon_only = trimmed.trim_end_matches([' ', '\t']);
                    if colon_only.len() == fence_len && colon_only.bytes().all(|b| b == b':') {
                        close_idx = Some(j);
                        break;
                    }
                }
            }

            if let Some(close) = close_idx {
                let raw_body = lines[i + 1..close].join("\n");
                let rendered_body = render_directives_as_text(&raw_body);
                if let Some(rendered) = render_container_directive(name, label, &rendered_body) {
                    for l in rendered.split('\n') {
                        out.push(l.to_string());
                    }
                    i = close + 1;
                    continue;
                }
            }
        }

        // Check leaf directive (`::name[label]{attrs}`).
        if let Some(caps) = LEAF_DIRECTIVE_RE.captures(line) {
            let name = &caps[1];
            let label = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let attrs_raw = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            if let Some(rendered) = render_leaf_directive(name, label, attrs_raw) {
                out.push(rendered);
                i += 1;
                continue;
            }
        }

        out.push(render_inline_directives_in_line(line));
        i += 1;
    }

    out.join("\n")
}

// ── Public markdown parser & slicer ──────────────────────────────────────────

struct RawStep {
    title: String,
    content: String,
    time_seconds: Option<u32>,
    optional: bool,
}

/// Split source markdown into 1-indexed parser-v2 steps keyed on `###` (H3)
/// headings, stripping frontmatter, `[VALIDATE_n]`/`[DONE]` markers, and
/// image-directive comments; absolutizing relative image URLs when `provenance`
/// is supplied; and normalizing inline/container directives to plain text.
pub fn parse_markdown_steps(
    markdown: &str,
    provenance: Option<&RepoProvenance>,
) -> Vec<ParsedStep> {
    if markdown.is_empty() {
        return Vec::new();
    }

    let normalized = markdown.replace("\r\n", "\n").replace('\r', "\n");
    let body = FRONTMATTER_RE.replace(&normalized, "");
    let lines: Vec<&str> = body.split('\n').collect();

    let mut fence = FenceTracker::new();
    let commented = comment_line_flags(&lines);

    let mut raw: Vec<RawStep> = Vec::new();
    let mut current_title = String::new();
    let mut current_time_seconds: Option<u32> = None;
    let mut current_optional = false;
    let mut current_lines: Vec<&str> = Vec::new();
    let mut in_step = false;

    let flush = |in_step: bool,
                 current_title: &str,
                 current_time_seconds: Option<u32>,
                 current_optional: bool,
                 current_lines: &[&str],
                 raw: &mut Vec<RawStep>| {
        if !in_step {
            return;
        }
        let filtered: Vec<&str> = current_lines
            .iter()
            .copied()
            .filter(|l| !VALIDATE_LINE_RE.is_match(l) && !DONE_LINE_RE.is_match(l))
            .collect();
        raw.push(RawStep {
            title: current_title.to_string(),
            content: filtered.join("\n").trim().to_string(),
            time_seconds: current_time_seconds,
            optional: current_optional,
        });
    };

    for (i, &line) in lines.iter().enumerate() {
        if fence.in_fence(line) {
            if in_step {
                current_lines.push(line);
            }
            continue;
        }
        if commented[i] {
            continue;
        }

        if let Some(caps) = H3_RE.captures(line) {
            flush(
                in_step,
                &current_title,
                current_time_seconds,
                current_optional,
                &current_lines,
                &mut raw,
            );
            let attrs = parse_step_heading_attrs(caps[1].trim());
            current_title = attrs.title;
            current_time_seconds = attrs.time_seconds;
            current_optional = attrs.optional;
            current_lines.clear();
            in_step = true;
            continue;
        }
        if in_step {
            current_lines.push(line);
        }
    }

    flush(
        in_step,
        &current_title,
        current_time_seconds,
        current_optional,
        &current_lines,
        &mut raw,
    );

    raw.into_iter()
        .enumerate()
        .map(|(idx, s)| {
            let heading = format!("### {}", s.title);
            let stripped = strip_image_directive_comments(&s.content);
            let stripped_trimmed = stripped.trim();
            let raw_md = if stripped_trimmed.is_empty() {
                heading
            } else {
                format!("{heading}\n\n{stripped_trimmed}")
            };
            // `text` is projected from parsed markdown BEFORE absolutization,
            // directive rendering, and OPTION filtering — matching JS parity.
            let text = strip_markdown_to_text(&raw_md);
            let absolutized = absolutize_image_paths(&raw_md, provenance);
            let rendered_md = render_directives_as_text(&absolutized);
            let time_minutes = s
                .time_seconds
                .map(|sec| sec.saturating_add(30).div_euclid(60).max(1));

            ParsedStep {
                number: idx + 1,
                title: s.title,
                markdown: rendered_md,
                text,
                time_minutes,
                optional: s.optional,
            }
        })
        .collect()
}

/// Build a `StepSlice` from an already-parsed step slice (shared by direct and cached paths).
pub(crate) fn slice_from_parsed_markdown(
    slug: &str,
    steps: &[ParsedStep],
    step_number: usize,
    variants: Option<&VariantPreferences>,
) -> Option<StepSlice> {
    if step_number == 0 || steps.is_empty() {
        return None;
    }
    let step = steps.iter().find(|s| s.number == step_number)?;
    let text_length = step.text.chars().count();
    let content = match variants {
        Some(v) if !v.is_empty() => filter_variants(&step.markdown, v),
        _ => step.markdown.clone(),
    };

    Some(StepSlice {
        slug: slug.to_lowercase(),
        step_number,
        step_title: step.title.clone(),
        content,
        content_format: "markdown".to_string(),
        text_length,
        total_steps: steps.len(),
        time_minutes: step.time_minutes,
        optional: if step.optional { Some(true) } else { None },
    })
}

/// Slice a single 1-indexed step from tutorial source markdown.
///
/// - `text_length` is measured from the parsed plaintext (before OPTION variant filtering).
/// - Applies `filter_variants` to `content` when `variants` is `Some` and non-empty.
/// - Returns `None` if `step_number == 0`, out of range, or no steps exist.
pub fn slice_markdown_step(
    slug: &str,
    markdown: &str,
    step_number: usize,
    variants: Option<&VariantPreferences>,
    provenance: Option<&RepoProvenance>,
) -> Option<StepSlice> {
    if step_number == 0 {
        return None;
    }
    let steps = parse_markdown_steps(markdown, provenance);
    slice_from_parsed_markdown(slug, &steps, step_number, variants)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V2_BODY: &str = "\
---
title: Hello CAP
parser: v2
---

Intro prose before the first step — not a step.

### Install CAP

Run `npm install -g @sap/cds-dk`.

### Init the project {time=5m optional}

<!-- border -->
![screenshot](init.png)

```bash
### this heading is inside a fence, not a step
cds init bookshop
```

[VALIDATE_1]
[DONE]

<!--
### Commented out step
should not be counted
-->

### Start the server {time=90s}

Click :ui[Run] or open :menu[File > Save] with :kbd[Mod+S].";

    #[test]
    fn strips_frontmatter_and_splits_steps_accurately() {
        let steps = parse_markdown_steps(V2_BODY, None);
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].number, 1);
        assert_eq!(steps[0].title, "Install CAP");
        assert_eq!(steps[0].time_minutes, None);
        assert!(!steps[0].optional);
        assert!(steps[0].markdown.starts_with("### Install CAP\n\n"));
        assert!(!steps[0].markdown.contains("Intro prose"));

        // Step 2: fenced H3 preserved, markers & border comment stripped, attrs parsed
        assert_eq!(steps[1].title, "Init the project");
        assert_eq!(steps[1].time_minutes, Some(5));
        assert!(steps[1].optional);
        assert!(
            steps[1]
                .markdown
                .contains("### this heading is inside a fence")
        );
        assert!(!steps[1].markdown.contains("<!-- border -->"));
        assert!(steps[1].markdown.contains("![screenshot](init.png)"));
        assert!(!steps[1].markdown.contains("[VALIDATE_1]"));
        assert!(!steps[1].markdown.contains("[DONE]"));

        // Step 3: 90s rounds to 2 minutes, inline directives normalized
        assert_eq!(steps[2].title, "Start the server");
        assert_eq!(steps[2].time_minutes, Some(2));
        assert!(!steps[2].optional);
        assert!(steps[2].markdown.contains("**Run**"));
        assert!(steps[2].markdown.contains("**File → Save**"));
        assert!(steps[2].markdown.contains("Mod+S"));
        assert!(!steps[2].markdown.contains(":ui["));
        assert!(!steps[2].markdown.contains(":menu["));
        assert!(!steps[2].markdown.contains(":kbd["));
    }

    #[test]
    fn invalid_heading_attrs_fail_open() {
        let md = "### Deploy the app {time=5x}\n\nBody.";
        let steps = parse_markdown_steps(md, None);
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].title, "Deploy the app {time=5x}");
        assert_eq!(steps[0].time_minutes, None);
        assert!(!steps[0].optional);
    }

    #[test]
    fn image_absolutization_with_provenance() {
        let md = "\
### Images

![rel](images/step1.png)
![dot](./flat.png)
![abs](https://example.com/a.png)
![up](../shared/logo.png)";

        // Short repo name (RepoCatalog convention -> auto-prefixes sap-tutorials/)
        let prov_short = RepoProvenance {
            repo_name: Some("Tutorials".into()),
            branch: Some("master".into()),
            slug: "hello-cap".into(),
        };
        let steps = parse_markdown_steps(md, Some(&prov_short));
        let m = &steps[0].markdown;
        let base =
            "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/hello-cap";
        assert!(m.contains(&format!("![rel]({base}/images/step1.png)")));
        assert!(m.contains(&format!("![dot]({base}/flat.png)")));
        assert!(m.contains("![abs](https://example.com/a.png)"));
        assert!(m.contains("![up](../shared/logo.png)"));

        // Explicit owner/repo form
        let prov_full = RepoProvenance {
            repo_name: Some("sap-tutorials/btp-cap".into()),
            branch: Some("main".into()),
            slug: "cap-demo".into(),
        };
        let steps_full = parse_markdown_steps(md, Some(&prov_full));
        assert!(steps_full[0].markdown.contains(
            "![rel](https://raw.githubusercontent.com/sap-tutorials/btp-cap/main/tutorials/cap-demo/images/step1.png)"
        ));
    }

    #[test]
    fn slice_markdown_step_bounds_and_text_length_before_variant_filter() {
        let md = "\
### Run the app

[OPTION BEGIN [Java] sync=runtime]
Run `mvn spring-boot:run` with a very long explanation of Spring Boot startup.
[OPTION END]

[OPTION BEGIN [Node.js] sync=runtime]
Run `npm start`.
[OPTION END]";

        assert!(slice_markdown_step("demo", md, 0, None, None).is_none());
        assert!(slice_markdown_step("demo", md, 2, None, None).is_none());

        let unfiltered = slice_markdown_step("demo", md, 1, None, None).unwrap();
        let mut prefs = VariantPreferences::new();
        prefs.insert("runtime".into(), "node".into());
        let filtered = slice_markdown_step("demo", md, 1, Some(&prefs), None).unwrap();

        assert_eq!(filtered.content_format, "markdown");
        assert_eq!(filtered.total_steps, 1);
        assert!(filtered.content.contains("Run `npm start`."));
        assert!(!filtered.content.contains("mvn spring-boot:run"));
        // text_length is measured from parsed text BEFORE variant filtering!
        assert_eq!(filtered.text_length, unfiltered.text_length);
        assert!(filtered.text_length > filtered.content.len());
    }

    #[test]
    fn directives_inside_code_spans_and_fences_are_preserved() {
        let md = "\
### Directives

Use `:ui[Save]` in markdown, and click :ui[Save] in the UI.
Ask :ask[How does CAP work?] and read :note[2471802].
Unknown :foo[bar] stays verbatim.

:::qa-only[internal]
Secret QA note
:::

```md
:ui[NotReplaced]
```";
        let steps = parse_markdown_steps(md, None);
        let m = &steps[0].markdown;
        assert!(m.contains("Use `:ui[Save]` in markdown, and click **Save** in the UI."));
        assert!(m.contains("Ask Joule: \"How does CAP work?\""));
        assert!(m.contains("SAP Note 2471802"));
        assert!(m.contains("Unknown :foo[bar] stays verbatim."));
        assert!(!m.contains("Secret QA note"));
        assert!(m.contains(":ui[NotReplaced]"));
    }

    #[test]
    fn step_slice_serializes_camel_case_and_omits_none_pacing() {
        let slice = slice_markdown_step("Hello-CAP", V2_BODY, 1, None, None).unwrap();
        let json = serde_json::to_value(&slice).unwrap();
        assert_eq!(json["slug"], "hello-cap");
        assert_eq!(json["stepNumber"], 1);
        assert_eq!(json["stepTitle"], "Install CAP");
        assert_eq!(json["contentFormat"], "markdown");
        assert_eq!(json["totalSteps"], 3);
        assert!(json.get("timeMinutes").is_none());
        assert!(json.get("optional").is_none());

        let slice2 = slice_markdown_step("Hello-CAP", V2_BODY, 2, None, None).unwrap();
        let json2 = serde_json::to_value(&slice2).unwrap();
        assert_eq!(json2["timeMinutes"], 5);
        assert_eq!(json2["optional"], true);
    }

    #[test]
    fn crlf_tilde_fences_duration_edges_and_empty_inputs() {
        assert!(parse_markdown_steps("", None).is_empty());
        assert!(parse_markdown_steps("# Title only\n\nNo H3 steps.", None).is_empty());

        let md = "\
---\r
title: Edge\r
notes: |\r
### not a step in frontmatter\r
---\r
\r
### Quick {time=10s}\r
\r
~~~\r
### inside tilde fence\r
~~~\r
\r
### Long {time=1h30m}\r
\r
:::details[Why]\r
Explanation with :icon[add]{label=\"Add Item\"} and :tutorial[cap-tut]{label=\"Start here\"}.\r
:::\r
\r
### Zero {time=0m}\r
\r
body\r
\r
### OverMax {time=9h}\r
\r
body\r
\r
### EmptyBraces {}\r
\r
body";

        let steps = parse_markdown_steps(md, None);
        assert_eq!(steps.len(), 5);
        assert_eq!(steps[0].title, "Quick");
        assert_eq!(steps[0].time_minutes, Some(1)); // 10s clamps to min 1 min
        assert!(steps[0].markdown.contains("### inside tilde fence"));
        assert!(!steps[0].markdown.contains('\r'));

        assert_eq!(steps[1].title, "Long");
        assert_eq!(steps[1].time_minutes, Some(90));
        assert!(steps[1].markdown.contains("**Details: Why**"));
        assert!(steps[1].markdown.contains("Add Item"));
        assert!(steps[1].markdown.contains("Start here"));

        // Invalid durations fail open (brace kept on title, no time_minutes)
        assert_eq!(steps[2].title, "Zero {time=0m}");
        assert_eq!(steps[2].time_minutes, None);
        assert_eq!(steps[3].title, "OverMax {time=9h}");
        assert_eq!(steps[3].time_minutes, None);

        // Empty braces stripped cleanly
        assert_eq!(steps[4].title, "EmptyBraces");
        assert_eq!(steps[4].time_minutes, None);
    }
}
